"""
Tier-based LLM client. Code asks for a *tier* ("fast" / "reason"), never a model name.
LiteLLM proxy maps tiers to local Ollama/vLLM models (see docker/litellm/config.yaml).

`structured()` = ask for JSON, validate with Pydantic, feed validation errors back and retry.
Small local models need this loop; do not skip it.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol, TypeVar
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ValidationError

from aai.core.config import ROOT, get_settings

T = TypeVar("T", bound=BaseModel)


class LLMCallRecord(BaseModel):
    """Privacy-safe telemetry record for local LLM governance (hashes only; never stores client data)."""

    ts: str
    tier: str
    model: str
    schema_name: str
    system_sha256: str
    latency_ms: float
    retries_used: int = 0
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    total_tokens: int | None = None
    success: bool = True
    error: str | None = None
    fallback_used: bool = False
    agent_id: str | None = None


def fit_prompt_to_budget(system: str, user: str, max_chars: int | None = None) -> tuple[str, bool]:
    """Deterministically trim oversized user prompts to fit local model context limits."""
    budget = max_chars if max_chars is not None else get_settings().llm_max_context_chars
    budget = max(512, int(budget))
    available = max(256, budget - len(system) - 64)
    if len(user) <= available:
        return user, False
    marker = "\n...[truncated for local context budget]...\n"
    keep = max(64, available - len(marker))
    head = int(keep * 0.65)
    tail = keep - head
    trimmed = f"{user[:head]}{marker}{user[-tail:]}" if tail > 0 else f"{user[:head]}{marker}"
    return trimmed, True


def is_local_endpoint(url: str, allow_lan: bool = True) -> tuple[bool, str]:
    parsed = urlsplit(url.strip())
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "missing hostname in URL"
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True, "loopback"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback:
            return True, "loopback"
        if allow_lan and (ip.is_private or ip.is_link_local):
            return True, "private-lan"
        return False, f"public IP {host} disallowed in offline mode"
    except ValueError:
        if host in {"host.docker.internal", "litellm", "ollama"}:
            return True, "local-container-host"
        if allow_lan and (host.endswith((".local", ".internal", ".lan")) or "." not in host):
            return True, "internal-hostname"
        return False, f"external domain {host!r} disallowed in offline mode"


def ensure_local_llm_endpoint(url: str, allow_lan: bool = True) -> None:
    ok, reason = is_local_endpoint(url, allow_lan=allow_lan)
    if not ok:
        raise RuntimeError(f"Offline egress policy blocked LLM endpoint {url!r}: {reason}")


def record_llm_call(rec: LLMCallRecord, path: Path | None = None) -> None:
    p = path or get_settings().llm_telemetry_jsonl
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a", encoding="utf-8") as f:
        f.write(rec.model_dump_json() + "\n")


def read_llm_telemetry(path: Path | None = None, limit: int | None = None) -> list[LLMCallRecord]:
    p = path or get_settings().llm_telemetry_jsonl
    if not p.exists():
        return []
    rows = [
        LLMCallRecord.model_validate_json(line)
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    return rows[-limit:] if limit else rows


def summarize_llm_telemetry(path: Path | None = None) -> dict:
    rows = read_llm_telemetry(path)
    if not rows:
        return {
            "total_calls": 0,
            "success_count": 0,
            "failure_count": 0,
            "retry_total": 0,
            "total_tokens": 0,
            "avg_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "by_tier": {},
        }
    latencies = sorted(r.latency_ms for r in rows)
    p95_idx = min(len(latencies) - 1, int(0.95 * (len(latencies) - 1)))
    by_tier: dict[str, int] = {}
    for r in rows:
        by_tier[r.tier] = by_tier.get(r.tier, 0) + 1
    return {
        "total_calls": len(rows),
        "success_count": sum(1 for r in rows if r.success),
        "failure_count": sum(1 for r in rows if not r.success),
        "retry_total": sum(r.retries_used for r in rows),
        "total_tokens": sum(r.total_tokens or 0 for r in rows),
        "avg_latency_ms": round(sum(latencies) / len(latencies), 2),
        "p95_latency_ms": round(latencies[p95_idx], 2),
        "by_tier": by_tier,
    }


class LLM(Protocol):
    def chat(self, tier: str, system: str, user: str) -> str: ...
    def structured(self, tier: str, schema: type[T], system: str, user: str, retries: int = 2) -> T: ...


def _extract_json(text: str) -> str:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start != -1 and end > start:
        return text[start : end + 1]
    return text


class LiteLLMClient:
    def __init__(self, telemetry: bool = True):
        from openai import OpenAI

        s = get_settings()
        if s.offline:
            ensure_local_llm_endpoint(s.llm_base_url, allow_lan=s.allow_lan_llm)
        self._telemetry = telemetry
        self._json_schema_mode = s.llm_json_schema_mode
        self._cache_enabled = s.llm_cache_enabled
        self._mem_cache: dict[str, str] = {}
        self._client = OpenAI(base_url=s.llm_base_url, api_key=s.llm_api_key, timeout=s.llm_timeout_s)
        cfg = yaml.safe_load((s.configs_dir / "models.yaml").read_text(encoding="utf-8"))
        self._tiers = cfg["tiers"]
        self._agent_routing: dict[str, str] = dict(cfg.get("agent_routing") or {})
        self._fallback_order: list[str] = list(cfg.get("fallback_order") or ["reason", "fast"])

    def _tiers_for_agent(self, agent_id: str, override_tier: str | None = None) -> list[str]:
        primary = override_tier or self._agent_routing.get(agent_id) or "reason"
        ordered = [primary] + [t for t in self._fallback_order if t != primary]
        return [t for t in dict.fromkeys(ordered) if t in self._tiers] or list(self._tiers.keys())

    def _tier(self, tier: str) -> dict:
        if tier not in self._tiers:
            raise KeyError(f"Unknown tier {tier!r}; defined: {list(self._tiers)}")
        return self._tiers[tier]

    def _cache_key(self, model: str, schema_name: str, system: str, user: str) -> str:
        blob = f"{model}\0{schema_name}\0{system}\0{user}".encode()
        return "aai:llm:" + hashlib.sha256(blob).hexdigest()

    def _cache_get(self, key: str) -> str | None:
        return self._mem_cache.get(key)

    def _cache_set(self, key: str, value: str) -> None:
        if len(self._mem_cache) > 512:
            self._mem_cache.clear()
        self._mem_cache[key] = value

    def _raw_chat(
        self,
        tier: str,
        system: str,
        user: str,
        response_format: dict | None = None,
    ) -> tuple[str, tuple[int | None, int | None, int | None]]:
        t = self._tier(tier)
        kwargs: dict = {
            "model": t["model"],
            "temperature": t.get("temperature", 0.0),
            "max_tokens": t.get("max_tokens", 2000),
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if response_format is not None:
            kwargs["response_format"] = response_format
        try:
            resp = self._client.chat.completions.create(**kwargs)
        except Exception as e:
            if response_format is not None and any(
                tok in str(e).lower()
                for tok in ("response_format", "json_schema", "unsupported", "400", "422")
            ):
                self._json_schema_mode = False
                kwargs.pop("response_format", None)
                resp = self._client.chat.completions.create(**kwargs)
            else:
                raise
        usage = getattr(resp, "usage", None)
        toks = (
            (
                getattr(usage, "prompt_tokens", None),
                getattr(usage, "completion_tokens", None),
                getattr(usage, "total_tokens", None),
            )
            if usage is not None
            else (None, None, None)
        )
        return (resp.choices[0].message.content or ""), toks

    def chat(
        self,
        tier: str,
        system: str,
        user: str,
        *,
        agent_id: str | None = None,
        fallback_used: bool = False,
    ) -> str:
        t0 = time.perf_counter()
        t = self._tier(tier)
        bounded_user, _ = fit_prompt_to_budget(system, user, t.get("max_context_chars"))
        sys_hash = hashlib.sha256(system.encode("utf-8")).hexdigest()[:16]
        try:
            content, (pt, ct, tt) = self._raw_chat(tier, system, bounded_user)
            if self._telemetry:
                record_llm_call(
                    LLMCallRecord(
                        ts=datetime.now(UTC).isoformat(),
                        tier=tier,
                        model=t["model"],
                        schema_name="chat",
                        system_sha256=sys_hash,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        prompt_tokens=pt,
                        completion_tokens=ct,
                        total_tokens=tt,
                        success=True,
                        fallback_used=fallback_used,
                        agent_id=agent_id,
                    )
                )
            return content
        except Exception as e:
            if self._telemetry:
                record_llm_call(
                    LLMCallRecord(
                        ts=datetime.now(UTC).isoformat(),
                        tier=tier,
                        model=t["model"],
                        schema_name="chat",
                        system_sha256=sys_hash,
                        latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        success=False,
                        error=type(e).__name__,
                        fallback_used=fallback_used,
                        agent_id=agent_id,
                    )
                )
            raise

    def structured(
        self,
        tier: str,
        schema: type[T],
        system: str,
        user: str,
        retries: int = 2,
        *,
        agent_id: str | None = None,
        fallback_used: bool = False,
    ) -> T:
        t0 = time.perf_counter()
        t = self._tier(tier)
        sys_hash = hashlib.sha256(system.encode("utf-8")).hexdigest()[:16]
        schema_json = json.dumps(schema.model_json_schema(), indent=1)
        sys_full = (
            f"{system}\n\nRespond with ONE JSON object only, no prose, no markdown fences, "
            f"matching this JSON Schema:\n{schema_json}"
        )
        bounded_user, _ = fit_prompt_to_budget(sys_full, user, t.get("max_context_chars"))
        cache_key = self._cache_key(t["model"], schema.__name__, sys_full, bounded_user)
        if self._cache_enabled and float(t.get("temperature", 0.0)) == 0.0:
            cached = self._cache_get(cache_key)
            if cached is not None:
                return schema.model_validate_json(cached)

        resp_fmt = (
            {
                "type": "json_schema",
                "json_schema": {
                    "name": schema.__name__,
                    "schema": schema.model_json_schema(),
                    "strict": True,
                },
            }
            if self._json_schema_mode
            else None
        )
        prompt, last_err = bounded_user, ""
        pt_sum, ct_sum, tt_sum = 0, 0, 0
        saw_usage = False
        for attempt in range(retries + 1):
            raw, (pt, ct, tt) = self._raw_chat(tier, sys_full, prompt, response_format=resp_fmt)
            if tt is not None:
                saw_usage = True
                pt_sum += pt or 0
                ct_sum += ct or 0
                tt_sum += tt or 0
            try:
                parsed = schema.model_validate_json(_extract_json(raw))
                if self._cache_enabled and float(t.get("temperature", 0.0)) == 0.0:
                    self._cache_set(cache_key, parsed.model_dump_json())
                if self._telemetry:
                    record_llm_call(
                        LLMCallRecord(
                            ts=datetime.now(UTC).isoformat(),
                            tier=tier,
                            model=t["model"],
                            schema_name=schema.__name__,
                            system_sha256=sys_hash,
                            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                            retries_used=attempt,
                            prompt_tokens=pt_sum if saw_usage else None,
                            completion_tokens=ct_sum if saw_usage else None,
                            total_tokens=tt_sum if saw_usage else None,
                            success=True,
                            fallback_used=fallback_used,
                            agent_id=agent_id,
                        )
                    )
                return parsed
            except (ValidationError, ValueError) as e:
                last_err = str(e)[:1500]
                prompt = f"{bounded_user}\n\nYour previous answer was invalid:\n{last_err}\nReturn corrected JSON only."
        if self._telemetry:
            record_llm_call(
                LLMCallRecord(
                    ts=datetime.now(UTC).isoformat(),
                    tier=tier,
                    model=t["model"],
                    schema_name=schema.__name__,
                    system_sha256=sys_hash,
                    latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    retries_used=retries,
                    prompt_tokens=pt_sum if saw_usage else None,
                    completion_tokens=ct_sum if saw_usage else None,
                    total_tokens=tt_sum if saw_usage else None,
                    success=False,
                    error="ValidationError",
                    fallback_used=fallback_used,
                    agent_id=agent_id,
                )
            )
        raise ValueError(f"LLM failed schema validation after {retries + 1} attempts: {last_err}")

    def chat_for_agent(
        self,
        agent_id: str,
        system: str,
        user: str,
        override_tier: str | None = None,
    ) -> tuple[str, dict]:
        tiers = self._tiers_for_agent(agent_id, override_tier)
        last_exc: Exception | None = None
        attempted: list[str] = []
        for idx, tier in enumerate(tiers):
            attempted.append(tier)
            try:
                content = self.chat(tier, system, user, agent_id=agent_id, fallback_used=idx > 0)
                return content, {
                    "agent_id": agent_id,
                    "tier_used": tier,
                    "fallback_used": idx > 0,
                    "attempted_tiers": attempted,
                }
            except Exception as exc:
                last_exc = exc
        raise last_exc or RuntimeError(f"No model tiers available for agent {agent_id!r}")

    def structured_for_agent(
        self,
        agent_id: str,
        schema: type[T],
        system: str,
        user: str,
        retries: int = 2,
        override_tier: str | None = None,
    ) -> tuple[T, dict]:
        tiers = self._tiers_for_agent(agent_id, override_tier)
        last_exc: Exception | None = None
        attempted: list[str] = []
        for idx, tier in enumerate(tiers):
            attempted.append(tier)
            try:
                parsed = self.structured(
                    tier, schema, system, user, retries=retries, agent_id=agent_id, fallback_used=idx > 0
                )
                return parsed, {
                    "agent_id": agent_id,
                    "tier_used": tier,
                    "fallback_used": idx > 0,
                    "attempted_tiers": attempted,
                }
            except Exception as exc:
                last_exc = exc
        raise last_exc or RuntimeError(f"No model tiers available for agent {agent_id!r}")


def get_llm() -> LLM:
    return LiteLLMClient()


class StubLLM:
    """Deterministic offline stand-in for tests / CI / eval baseline. Returns the vetted library baseline
    (found via the 'LIBRARY_ID:' line the prompt builder emits) so the whole pipeline runs with no model."""

    def __init__(self, telemetry: bool = False):
        self._telemetry = telemetry

    def chat(self, tier: str, system: str, user: str) -> str:
        if self._telemetry:
            record_llm_call(
                LLMCallRecord(
                    ts=datetime.now(UTC).isoformat(),
                    tier=tier,
                    model="stub",
                    schema_name="chat",
                    system_sha256=hashlib.sha256(system.encode("utf-8")).hexdigest()[:16],
                    latency_ms=0.0,
                )
            )
        return "stub"

    def structured(self, tier: str, schema: type[T], system: str, user: str, retries: int = 2) -> T:
        from aai.agents.vapt.library import FindingLibrary
        from aai.agents.vapt.summary import SummaryDraft
        from aai.schemas.vapt import EnrichedFields

        if self._telemetry:
            record_llm_call(
                LLMCallRecord(
                    ts=datetime.now(UTC).isoformat(),
                    tier=tier,
                    model="stub",
                    schema_name=schema.__name__,
                    system_sha256=hashlib.sha256(system.encode("utf-8")).hexdigest()[:16],
                    latency_ms=0.0,
                )
            )

        if schema is SummaryDraft:
            return SummaryDraft(  # type: ignore[return-value]
                overview="Testing identified the issues listed in this report.",
                key_risks=["See findings summary"],
                recommendation_themes=["Remediate by severity"],
            )
        if schema is EnrichedFields:
            m = re.search(r"LIBRARY_ID:\s*(\S+)", user)
            lib = FindingLibrary.load().get(m.group(1)) if m else None
            if m and lib is None and (ROOT / "data" / "finding_library").is_dir():
                lib = FindingLibrary.load(ROOT / "data" / "finding_library").get(m.group(1))
            if lib:
                return EnrichedFields(  # type: ignore[return-value]
                    description=lib.description,
                    business_impact=lib.business_impact,
                    steps_to_reproduce=["Send the request shown in the evidence.", "Observe the response."],
                    remediation=lib.remediation,
                    remediation_code=lib.remediation_code,
                    remediation_code_lang=lib.remediation_code_lang,
                    cvss_vector=lib.default_cvss_vector,
                    finding_library_id=lib.id,
                    confidence="high",
                )
            return EnrichedFields(  # type: ignore[return-value]
                description="(stub) no library entry",
                business_impact="(stub)",
                steps_to_reproduce=["(stub)"],
                remediation="(stub)",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                confidence="low",
            )
        raise NotImplementedError(f"StubLLM cannot produce {schema}")

    def _routed_tier(self, agent_id: str, override_tier: str | None = None) -> str:
        if override_tier:
            return override_tier
        try:
            cfg = yaml.safe_load((get_settings().configs_dir / "models.yaml").read_text(encoding="utf-8"))
            return str((cfg.get("agent_routing") or {}).get(agent_id) or "reason")
        except Exception:
            return "reason"

    def chat_for_agent(
        self,
        agent_id: str,
        system: str,
        user: str,
        override_tier: str | None = None,
    ) -> tuple[str, dict]:
        tier = self._routed_tier(agent_id, override_tier)
        bounded_user, _ = fit_prompt_to_budget(system, user)
        return self.chat(tier, system, bounded_user), {
            "agent_id": agent_id,
            "tier_used": tier,
            "fallback_used": False,
            "attempted_tiers": [tier],
        }

    def structured_for_agent(
        self,
        agent_id: str,
        schema: type[T],
        system: str,
        user: str,
        retries: int = 2,
        override_tier: str | None = None,
    ) -> tuple[T, dict]:
        tier = self._routed_tier(agent_id, override_tier)
        bounded_user, _ = fit_prompt_to_budget(system, user)
        return self.structured(tier, schema, system, bounded_user, retries=retries), {
            "agent_id": agent_id,
            "tier_used": tier,
            "fallback_used": False,
            "attempted_tiers": [tier],
        }
