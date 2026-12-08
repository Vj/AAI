"""Central Agent Orchestration Engine (Sections 2 & 5):
Understand -> Plan -> Retrieve -> Execute (sequential/parallel) -> Analyse -> Verify -> Human Review -> Deliver."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from aai.agents.registry import build_default_tool_registry
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.db import atomic_write_text, tenant_conn
from aai.core.redaction import injection_flags
from aai.core.tenancy import TenantContext
from aai.core.tools import ToolRegistry
from aai.core.verifier import (
    VerificationReport,
    verify_compliance_assessment,
    verify_contract_report,
    verify_incident_draft,
    verify_redteam_report,
    verify_vciso_digest,
)
from aai.schemas.compliance import ComplianceAssessment
from aai.schemas.contracts import ContractReviewReport
from aai.schemas.incident import IncidentDraft
from aai.schemas.redteam import RedTeamReport
from aai.schemas.vciso import VCISODigest

_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


class AgentMessage(BaseModel):
    msg_id: str
    ts: str
    sender: str
    recipient: str
    kind: Literal["plan", "request", "result", "verification", "approval"]
    payload: dict[str, Any] = Field(default_factory=dict)


class TaskStep(BaseModel):
    step_id: str
    title: str
    agent_id: str
    tool_name: str
    params: dict[str, Any] = Field(default_factory=dict)
    depends_on: list[str] = Field(default_factory=list)
    parallel_group: str | None = None
    idempotency_key: str
    status: Literal["pending", "running", "completed", "failed", "skipped", "cancelled"] = "pending"
    attempts: int = 0
    output: dict[str, Any] | None = None
    error: str | None = None


class ExecutionPlan(BaseModel):
    plan_id: str
    client_id: str
    created_by: str
    instruction: str
    intents: list[str] = Field(default_factory=list)
    workflow_stage: str = "planned"
    status: Literal[
        "planned", "running", "awaiting_approval", "delivered", "rejected", "cancelled", "failed"
    ] = "planned"
    retrieved_citations: list[str] = Field(default_factory=list)
    retrieved_conflicts: list[dict[str, Any]] = Field(default_factory=list)
    steps: list[TaskStep] = Field(default_factory=list)
    messages: list[AgentMessage] = Field(default_factory=list)
    verification: VerificationReport | None = None
    consolidated_result: dict[str, Any] = Field(default_factory=dict)
    approval_notes: str | None = None
    approved_by: str | None = None
    created_at: str
    updated_at: str


def _plan_path(ctx: TenantContext, plan_id: str) -> Path:
    ctx.require()
    if not _SAFE_ID.fullmatch(plan_id):
        raise ValueError(f"Invalid plan_id {plan_id!r}")
    return get_settings().data_dir / "outputs" / ctx.client_id / "orchestrator" / f"{plan_id}.json"


def _msg(
    sender: str,
    recipient: str,
    kind: Literal["plan", "request", "result", "verification", "approval"],
    payload: dict,
) -> AgentMessage:
    return AgentMessage(
        msg_id=f"msg-{uuid.uuid4().hex[:8]}",
        ts=datetime.now(UTC).isoformat(),
        sender=sender,
        recipient=recipient,
        kind=kind,
        payload=payload,
    )


def _idem_key(client_id: str, step_id: str, tool_name: str, params: dict) -> str:
    raw = json.dumps({"c": client_id, "s": step_id, "t": tool_name, "p": params}, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


class AgentOrchestrator:
    """Plans, dispatches, monitors, verifies, and gates multi-agent cybersecurity workflows."""

    def __init__(self, registry: ToolRegistry | None = None, use_postgres: bool | None = None):
        self.registry = registry or build_default_tool_registry()
        self._use_postgres = use_postgres

    def _postgres_enabled(self) -> bool:
        if self._use_postgres is not None:
            return self._use_postgres
        return get_settings().orchestrator_backend == "postgres"

    def save_plan(self, ctx: TenantContext, plan: ExecutionPlan) -> None:
        ctx.require()
        plan.updated_at = datetime.now(UTC).isoformat()
        payload_json = plan.model_dump_json(indent=2)
        atomic_write_text(_plan_path(ctx, plan.plan_id), payload_json)
        if self._postgres_enabled():
            with tenant_conn(ctx) as c:
                c.execute(
                    "INSERT INTO orchestrator_plans (plan_id, client_id, status, payload, updated_at)"
                    " VALUES (%s, %s, %s, %s, now())"
                    " ON CONFLICT (plan_id) DO UPDATE SET"
                    " status = EXCLUDED.status, payload = EXCLUDED.payload, updated_at = now()",
                    (plan.plan_id, ctx.client_id, plan.status, payload_json),
                )

    def load_plan(self, ctx: TenantContext, plan_id: str) -> ExecutionPlan:
        ctx.require()
        if self._postgres_enabled():
            with tenant_conn(ctx) as c:
                row = c.execute(
                    "SELECT payload FROM orchestrator_plans WHERE plan_id = %s",
                    (plan_id,),
                ).fetchone()
            if row is not None:
                raw = json.dumps(row[0]) if isinstance(row[0], dict) else str(row[0])
                return ExecutionPlan.model_validate_json(raw)
        p = _plan_path(ctx, plan_id)
        if not p.exists():
            raise FileNotFoundError(f"Plan {plan_id!r} not found")
        return ExecutionPlan.model_validate_json(p.read_text(encoding="utf-8"))

    def list_plans(self, ctx: TenantContext) -> list[str]:
        ctx.require()
        if self._postgres_enabled():
            with tenant_conn(ctx) as c:
                rows = c.execute("SELECT plan_id FROM orchestrator_plans ORDER BY updated_at DESC").fetchall()
            if rows:
                return [str(r[0]) for r in rows]
        d = get_settings().data_dir / "outputs" / ctx.client_id / "orchestrator"
        return sorted(p.stem for p in d.glob("*.json")) if d.exists() else []

    def plan(
        self, ctx: TenantContext, instruction: str, params: dict[str, Any] | None = None
    ) -> ExecutionPlan:
        """Understand natural-language instruction and decompose into sequential/parallel allowlisted steps."""
        ctx.require()
        inj = injection_flags(instruction)
        if inj:
            log_event(ctx, "orchestrator.injection_flagged", detail={"flags": inj})

        p = dict(params or {})
        low = instruction.lower()
        steps: list[TaskStep] = []
        intents: list[str] = []

        def _add(
            step_id: str,
            title: str,
            agent_id: str,
            tool_name: str,
            step_params: dict,
            depends_on: list[str] | None = None,
            parallel_group: str | None = None,
        ):
            steps.append(
                TaskStep(
                    step_id=step_id,
                    title=title,
                    agent_id=agent_id,
                    tool_name=tool_name,
                    params=step_params,
                    depends_on=depends_on or [],
                    parallel_group=parallel_group,
                    idempotency_key=_idem_key(ctx.client_id, step_id, tool_name, step_params),
                )
            )

        # 1. Threat Intel / CVE lookup
        cves = sorted({c.upper() for c in _CVE_RE.findall(instruction)}) or p.get("cves") or []
        if cves or any(k in low for k in ("kev", "epss", "threat intel", "feed status")):
            intents.append("threat_intel")
            if cves:
                _add(
                    "step-intel",
                    "Correlate CVE KEV/EPSS",
                    "threat_intel",
                    "intel.lookup_cve",
                    {"cves": cves},
                    parallel_group="intake",
                )
            else:
                _add(
                    "step-intel-status",
                    "Check Threat Intel Cache",
                    "threat_intel",
                    "intel.feed_status",
                    {},
                    parallel_group="intake",
                )

        # 2. Document Intelligence extraction / diff
        if p.get("document_path"):
            intents.append("document_extract")
            _add(
                "step-doc",
                "Extract Document Structure & Tables",
                "vapt",
                "docs.extract",
                {"path": p["document_path"]},
                parallel_group="intake",
            )
        if p.get("doc_v1") and p.get("doc_v2"):
            intents.append("document_diff")
            _add(
                "step-doc-diff",
                "Compare Document Versions",
                "contract",
                "docs.compare",
                {"path_v1": p["doc_v1"], "path_v2": p["doc_v2"]},
                parallel_group="intake",
            )

        # 3. VAPT scan + attack paths
        if p.get("scan_path") or any(k in low for k in ("vapt", "scan", "vulnerability", "attack path")):
            if p.get("scan_path"):
                intents.append("vapt_assessment")
                _add(
                    "step-vapt-ingest",
                    "Ingest & Scrub Vulnerability Scan",
                    "vapt",
                    "vapt.ingest_scan",
                    {"path": p["scan_path"], "correlate": bool(p.get("correlate", True))},
                    parallel_group="intake",
                )
                _add(
                    "step-vapt-paths",
                    "Synthesize Advisory Attack Paths",
                    "vapt",
                    "vapt.suggest_attack_paths",
                    {"findings": []},  # populated from step-vapt-ingest
                    depends_on=["step-vapt-ingest"],
                )

        # 4. GRC / ISO 27001 / SoA / Crosswalk
        if "evidence" in p or any(k in low for k in ("iso 27001", "soa", "grc", "compliance", "crosswalk")):
            intents.append("grc_compliance")
            depends = ["step-vapt-ingest"] if any(s.step_id == "step-vapt-ingest" for s in steps) else []
            _add(
                "step-grc",
                "Assess Compliance Crosswalk & Generate ISO 27001 SoA/RTP/CAPA",
                "grc",
                "grc.generate_bundle",
                {"evidence": p.get("evidence", []), "findings": p.get("findings", [])},
                depends_on=depends,
            )

        # 5. Contract Review / Diff
        if p.get("contract_path"):
            intents.append("contract_review")
            _add(
                "step-contract",
                "Review Contract Against Playbook",
                "contract",
                "contract.review_file",
                {"path": p["contract_path"]},
                parallel_group="intake",
            )
        elif p.get("contract_v1") and p.get("contract_v2"):
            intents.append("contract_compare")
            _add(
                "step-contract-diff",
                "Compare Contract Versions",
                "contract",
                "contract.compare_versions",
                {"path_v1": p["contract_v1"], "path_v2": p["contract_v2"]},
                parallel_group="intake",
            )

        # 6. Red Team Reporting
        if p.get("redteam_input"):
            intents.append("redteam_report")
            _add(
                "step-redteam",
                "Generate Red Team ATT&CK Report",
                "redteam",
                "redteam.build_report",
                {"data": p["redteam_input"]},
            )

        # 7. vCISO Digest
        if p.get("reports_dir") or any(k in low for k in ("vciso", "risk register", "sla")):
            if p.get("reports_dir"):
                intents.append("vciso_digest")
                _add(
                    "step-vciso",
                    "Consolidate vCISO Risk Register & SLA Digest",
                    "vciso",
                    "vciso.build_digest",
                    {"reports_dir": p["reports_dir"]},
                )

        # 8. CERT-In 6h Incident Draft
        if p.get("incident_input") or any(k in low for k in ("cert-in", "6h", "incident")):
            if p.get("incident_input"):
                intents.append("certin_incident")
                _add(
                    "step-incident",
                    "Draft CERT-In 6-Hour Incident Notification",
                    "incident",
                    "incident.draft_certin",
                    {"data": p["incident_input"]},
                )

        # Fallback read-only status step if natural language specified no file params yet
        if not steps:
            intents.append("status_check")
            _add(
                "step-status",
                "Inspect Offline Threat Intel & Platform Readiness",
                "threat_intel",
                "intel.feed_status",
                {},
            )

        now = datetime.now(UTC).isoformat()
        plan = ExecutionPlan(
            plan_id=f"plan-{uuid.uuid4().hex[:10]}",
            client_id=ctx.client_id,
            created_by=ctx.actor,
            instruction=instruction,
            intents=intents,
            workflow_stage="plan",
            status="planned",
            steps=steps,
            messages=[
                _msg(
                    "orchestrator",
                    "coordinator",
                    "plan",
                    {"intents": intents, "steps": [s.step_id for s in steps]},
                )
            ],
            created_at=now,
            updated_at=now,
        )
        self.save_plan(ctx, plan)
        log_event(
            ctx, "orchestrator.plan", resource=plan.plan_id, detail={"intents": intents, "steps": len(steps)}
        )
        return plan

    def _hydrate_dynamic_inputs(self, plan: ExecutionPlan, step: TaskStep) -> dict[str, Any]:
        params = dict(step.params)
        by_id = {s.step_id: s for s in plan.steps}
        if step.tool_name == "vapt.suggest_attack_paths" and "step-vapt-ingest" in by_id:
            ingest_out = (by_id["step-vapt-ingest"].output or {}).get("items", [])
            params["findings"] = ingest_out
        if (
            step.tool_name in ("grc.generate_bundle", "grc.assess_crosswalk")
            and "step-vapt-ingest" in by_id
            and not params.get("findings")
        ):
            params["findings"] = (by_id["step-vapt-ingest"].output or {}).get("items", [])
        return params

    def _run_verification(self, plan: ExecutionPlan) -> VerificationReport | None:
        for st in reversed(plan.steps):
            if st.status != "completed" or not st.output:
                continue
            data = st.output.get("data") or {}
            if st.tool_name == "contract.review_file":
                return verify_contract_report(ContractReviewReport.model_validate(data))
            if st.tool_name == "incident.draft_certin":
                return verify_incident_draft(IncidentDraft.model_validate(data))
            if st.tool_name == "redteam.build_report":
                return verify_redteam_report(RedTeamReport.model_validate(data))
            if st.tool_name == "vciso.build_digest":
                return verify_vciso_digest(VCISODigest.model_validate(data))
            if st.tool_name == "grc.assess_crosswalk":
                return verify_compliance_assessment(ComplianceAssessment.model_validate(data))
        return None

    def execute(
        self,
        ctx: TenantContext,
        plan_id: str,
        use_kb: bool = False,
        include_org_shared: bool = True,
    ) -> ExecutionPlan:
        """Execute remaining steps sequentially/in parallel, verify outputs, and stop at Human Review Gate."""
        ctx.require()
        plan = self.load_plan(ctx, plan_id)
        if plan.status == "cancelled":
            return plan
        if plan.status == "delivered":
            return plan

        if use_kb and not plan.retrieved_citations:
            plan.workflow_stage = "retrieve"
            try:
                from aai.retrieval.service import SharedKnowledgeService

                svc = SharedKnowledgeService()
                domain_map = {
                    "grc": "compliance",
                    "contract": "contracts",
                    "incident": "incident",
                    "vapt": "vapt",
                    "redteam": "redteam",
                    "vciso": "vciso",
                    "threat_intel": "threat_intel",
                }
                domains = [domain_map.get(i, "vapt") for i in plan.intents] or ["vapt"]
                if "vapt" not in domains:
                    domains.append("vapt")
                seen_cit: list[str] = []
                all_conflicts: list[dict[str, Any]] = []
                for dom in dict.fromkeys(domains):
                    res = svc.search(
                        ctx,
                        dom,
                        plan.instruction[:300],
                        k=3,
                        include_org_shared=include_org_shared,
                    )
                    for cit in res.get("citations", []):
                        if cit not in seen_cit:
                            seen_cit.append(cit)
                    all_conflicts.extend(res.get("conflicts", []))
                plan.retrieved_citations = seen_cit
                plan.retrieved_conflicts = all_conflicts
            except Exception:
                plan.retrieved_citations = []
                plan.retrieved_conflicts = []

        plan.status = "running"
        plan.workflow_stage = "execute"
        self.save_plan(ctx, plan)

        while True:
            plan = self.load_plan(ctx, plan_id)
            if plan.status == "cancelled":
                return plan
            completed_ids = {s.step_id for s in plan.steps if s.status == "completed"}
            ready = [
                s
                for s in plan.steps
                if s.status in ("pending", "failed") and all(dep in completed_ids for dep in s.depends_on)
            ]
            if not ready:
                break

            # Execute ready wave in parallel when multiple steps are unblocked
            for st in ready:
                st.status = "running"
                st.attempts += 1
                plan.messages.append(
                    _msg(
                        "orchestrator", st.agent_id, "request", {"step_id": st.step_id, "tool": st.tool_name}
                    )
                )
            self.save_plan(ctx, plan)

            def _exec_one(
                st: TaskStep, cur_plan: ExecutionPlan = plan
            ) -> tuple[str, dict | None, str | None]:
                try:
                    hydrated = self._hydrate_dynamic_inputs(cur_plan, st)
                    res = self.registry.invoke(ctx, st.agent_id, st.tool_name, hydrated)
                    return st.step_id, res.output, None
                except Exception as exc:
                    return st.step_id, None, str(exc)

            with ThreadPoolExecutor(max_workers=min(4, len(ready))) as pool:
                results = list(pool.map(_exec_one, ready))

            failed_any = False
            by_id = {s.step_id: s for s in plan.steps}
            for sid, out, err in results:
                st = by_id[sid]
                if err is None:
                    st.status = "completed"
                    st.output = out
                    st.error = None
                    plan.messages.append(
                        _msg(st.agent_id, "orchestrator", "result", {"step_id": sid, "status": "completed"})
                    )
                else:
                    st.status = "failed"
                    st.error = err
                    failed_any = True
                    plan.messages.append(
                        _msg(
                            st.agent_id,
                            "orchestrator",
                            "result",
                            {"step_id": sid, "status": "failed", "error": err},
                        )
                    )
            self.save_plan(ctx, plan)
            if failed_any:
                plan.status = "failed"
                plan.workflow_stage = "failed"
                self.save_plan(ctx, plan)
                return plan

        # Analyse & Verify
        plan.workflow_stage = "verify"
        plan.consolidated_result = {
            s.step_id: {"agent": s.agent_id, "tool": s.tool_name, "output": s.output} for s in plan.steps
        }
        plan.verification = self._run_verification(plan)
        if plan.verification:
            plan.messages.append(
                _msg(
                    "verifier",
                    "orchestrator",
                    "verification",
                    {
                        "can_approve": plan.verification.can_approve,
                        "coverage": plan.verification.evidence_coverage_score,
                        "blockers": plan.verification.blockers,
                    },
                )
            )

        plan.workflow_stage = "human_review"
        plan.status = "awaiting_approval"
        self.save_plan(ctx, plan)
        log_event(
            ctx, "orchestrator.ready_for_review", resource=plan.plan_id, detail={"steps": len(plan.steps)}
        )
        return plan

    def approve(
        self, ctx: TenantContext, plan_id: str, approved: bool = True, notes: str = ""
    ) -> ExecutionPlan:
        ctx.require()
        if ctx.role.lower() not in {"reviewer", "admin"}:
            raise PermissionError(f"Role {ctx.role!r} cannot approve orchestrator plans")
        plan = self.load_plan(ctx, plan_id)
        if plan.status != "awaiting_approval":
            raise ValueError(f"Plan {plan_id} is {plan.status!r}, not awaiting_approval")
        if approved and plan.verification and not plan.verification.can_approve:
            raise ValueError(
                "Verification blockers prevent approval: " + "; ".join(plan.verification.blockers)
            )

        plan.approved_by = ctx.actor
        plan.approval_notes = notes
        plan.status = "delivered" if approved else "rejected"
        plan.workflow_stage = "deliver" if approved else "rejected"
        plan.messages.append(
            _msg(ctx.actor, "orchestrator", "approval", {"approved": approved, "notes": notes})
        )
        self.save_plan(ctx, plan)
        log_event(
            ctx,
            "orchestrator.approve",
            resource=plan.plan_id,
            detail={"approved": approved, "actor": ctx.actor},
        )
        return plan

    def cancel(self, ctx: TenantContext, plan_id: str) -> ExecutionPlan:
        ctx.require()
        plan = self.load_plan(ctx, plan_id)
        if plan.status == "delivered":
            raise ValueError("Cannot cancel an already delivered plan")
        for st in plan.steps:
            if st.status in ("pending", "running"):
                st.status = "cancelled"
        plan.status = "cancelled"
        plan.workflow_stage = "cancelled"
        self.save_plan(ctx, plan)
        log_event(ctx, "orchestrator.cancel", resource=plan.plan_id)
        return plan
