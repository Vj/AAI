"""Controlled Tool Registry & per-agent allowlist enforcement (Section 5)."""

from __future__ import annotations

import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeout
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, Field

from aai.core.audit import log_event
from aai.core.redaction import injection_flags
from aai.core.tenancy import TenantContext


class ToolPermissionError(PermissionError):
    """Raised when an agent attempts to call an unregistered or unallowlisted tool."""


class ToolExecutionError(RuntimeError):
    """Raised when tool execution fails or times out after retries."""


class ToolSpec(BaseModel):
    name: str
    description: str
    agent_owner: str
    input_schema: str
    output_schema: str
    timeout_s: float = 30.0
    max_retries: int = 1
    requires_approval: bool = False
    read_only: bool = True


class ToolInvocationResult(BaseModel):
    tool_name: str
    agent_id: str
    success: bool
    output: dict[str, Any] = Field(default_factory=dict)
    latency_ms: float = 0.0
    attempts: int = 1
    error: str | None = None


@dataclass
class _RegisteredTool:
    spec: ToolSpec
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    handler: Callable[[TenantContext, BaseModel], BaseModel | dict[str, Any]]
    allowed_agents: set[str] = field(default_factory=set)


class ToolRegistry:
    """Centralized allowlisted tool executor with Pydantic I/O validation, timeouts, retries, and audit logs."""

    def __init__(self):
        self._tools: dict[str, _RegisteredTool] = {}

    def register(
        self,
        spec: ToolSpec,
        input_model: type[BaseModel],
        output_model: type[BaseModel],
        handler: Callable[[TenantContext, BaseModel], BaseModel | dict[str, Any]],
        allowed_agents: set[str] | None = None,
    ) -> None:
        owners = set(allowed_agents or {spec.agent_owner})
        owners.add(spec.agent_owner)
        self._tools[spec.name] = _RegisteredTool(
            spec=spec,
            input_model=input_model,
            output_model=output_model,
            handler=handler,
            allowed_agents=owners,
        )

    def grant(self, agent_id: str, tool_name: str) -> None:
        if tool_name not in self._tools:
            raise KeyError(f"Unknown tool {tool_name!r}")
        self._tools[tool_name].allowed_agents.add(agent_id)

    def specs(self) -> list[dict]:
        return [
            {**t.spec.model_dump(mode="json"), "allowed_agents": sorted(t.allowed_agents)}
            for t in sorted(self._tools.values(), key=lambda x: x.spec.name)
        ]

    def allowed_tools(self, agent_id: str) -> list[str]:
        return sorted(name for name, t in self._tools.items() if agent_id in t.allowed_agents)

    def invoke(
        self,
        ctx: TenantContext,
        agent_id: str,
        tool_name: str,
        payload: dict[str, Any],
        audit: bool = True,
    ) -> ToolInvocationResult:
        ctx.require()
        reg = self._tools.get(tool_name)
        if reg is None or agent_id not in reg.allowed_agents:
            if audit:
                log_event(
                    ctx,
                    "tool.denied",
                    resource=tool_name,
                    detail={
                        "agent_id": agent_id,
                        "reason": "unregistered" if reg is None else "not_allowlisted",
                    },
                )
            raise ToolPermissionError(f"Agent {agent_id!r} is not permitted to invoke tool {tool_name!r}")

        # Guard control parameters (recursively across strings/lists/dicts) against prompt-injection phrases
        def _scan_val(val: Any) -> list[str]:
            if isinstance(val, str):
                return injection_flags(val)
            if isinstance(val, list | tuple):
                hits: list[str] = []
                for item in val:
                    hits.extend(_scan_val(item))
                return hits
            if isinstance(val, dict):
                hits = []
                for item in val.values():
                    hits.extend(_scan_val(item))
                return hits
            return []

        guarded_keys = {
            "target_agent",
            "tool",
            "command",
            "instruction",
            "cves",
            "path",
            "path_v1",
            "path_v2",
            "reports_dir",
        }
        for k, v in payload.items():
            if k in guarded_keys:
                flags = _scan_val(v)
                if flags:
                    if audit:
                        log_event(ctx, "tool.injection_blocked", resource=tool_name, detail={"flags": flags})
                    raise ToolPermissionError(f"Prompt-injection pattern blocked in parameter {k!r}: {flags}")

        validated_in = reg.input_model.model_validate(payload)
        t0 = time.perf_counter()
        last_err: Exception | None = None

        for attempt in range(1, reg.spec.max_retries + 2):
            try:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    fut = pool.submit(reg.handler, ctx, validated_in)
                    raw_out = fut.result(timeout=reg.spec.timeout_s)
                validated_out = (
                    raw_out
                    if isinstance(raw_out, reg.output_model)
                    else reg.output_model.model_validate(raw_out)
                )
                elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
                if audit:
                    log_event(
                        ctx,
                        "tool.execute",
                        resource=tool_name,
                        detail={
                            "agent_id": agent_id,
                            "success": True,
                            "attempts": attempt,
                            "latency_ms": elapsed,
                        },
                    )
                return ToolInvocationResult(
                    tool_name=tool_name,
                    agent_id=agent_id,
                    success=True,
                    output=validated_out.model_dump(mode="json"),
                    latency_ms=elapsed,
                    attempts=attempt,
                )
            except FuturesTimeout:
                last_err = TimeoutError(f"Tool {tool_name} exceeded {reg.spec.timeout_s}s timeout")
            except Exception as e:
                last_err = e

        elapsed = round((time.perf_counter() - t0) * 1000.0, 2)
        if audit:
            log_event(
                ctx,
                "tool.execute",
                resource=tool_name,
                detail={
                    "agent_id": agent_id,
                    "success": False,
                    "attempts": reg.spec.max_retries + 1,
                    "error": str(last_err)[:300],
                },
            )
        raise ToolExecutionError(
            f"Tool {tool_name!r} failed after {reg.spec.max_retries + 1} attempt(s): {last_err}"
        )
