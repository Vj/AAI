"""
VAPT LangGraph state machine:

  enrich -> assign_ids -> review_gate (HUMAN INTERRUPT) -> assemble

State holds plain JSON dicts (not model objects) so any checkpointer can serialise it.
Resume the interrupt with:  Command(resume={"reviewer": "Name", "approved_ids": ["VAPT-001", ...]})
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TypedDict

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.library import FindingLibrary
from aai.agents.vapt.store import compute_governance_checksums, save_report
from aai.agents.vapt.summary import build_summary
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.llm import LLM
from aai.core.redaction import scrub_raw_evidence
from aai.core.tenancy import TenantContext
from aai.schemas.vapt import (
    SEVERITY_ORDER,
    Client,
    Engagement,
    Finding,
    RawFinding,
    Report,
    ScopeItem,
    ThreatIntel,
)
from aai.scoring.intel import lookup_cve_intel


@dataclass
class Deps:
    llm: LLM
    library: FindingLibrary
    ctx: TenantContext
    audit: bool = True
    retriever: Callable[[str], list[dict]] | None = None
    scrub_evidence: bool | None = None
    persist: bool = False


class State(TypedDict, total=False):
    raw: list[dict]  # RawFinding dicts (already deduped)
    context: dict  # client, engagement, scope, limitations, redact_terms
    enriched: list[dict]  # {raw, enriched, notes}
    findings: list[dict]  # Finding dicts with ids (approval flags filled after review)
    review: dict  # {"reviewer":..., "approved_ids":[...]}
    report: dict


def build_graph(deps: Deps, checkpointer=None):
    def _audit(action: str, detail: dict):
        if deps.audit:
            log_event(deps.ctx, action, resource=state_key(detail), detail=detail)

    def state_key(detail: dict) -> str:
        return str(detail.get("engagement", ""))

    def enrich_node(state: State) -> dict:
        ctx = state["context"]
        do_scrub = (
            deps.scrub_evidence if deps.scrub_evidence is not None else get_settings().scrub_evidence_secrets
        )
        out = []
        for rd in state["raw"]:
            raw = RawFinding.model_validate(rd)
            if do_scrub:
                raw = scrub_raw_evidence(raw)
            lib = deps.library.match(raw)
            fields, notes = enrich_finding(
                raw, lib, deps.llm, extra_terms=ctx.get("redact_terms"), retriever=deps.retriever
            )
            out.append(
                {
                    "raw": raw.model_dump(mode="json"),
                    "enriched": fields.model_dump(mode="json"),
                    "notes": notes,
                }
            )
        _audit("vapt.enrich", {"engagement": ctx["engagement"]["id"], "count": len(out)})
        return {"enriched": out}

    def assign_ids_node(state: State) -> dict:
        tmp = []
        for item in state["enriched"]:
            raw = RawFinding.model_validate(item["raw"])
            intel = [ThreatIntel.model_validate(x) for x in lookup_cve_intel(raw.cve)]
            f = Finding(
                id="TMP",
                raw=raw,
                enriched=item["enriched"],  # type: ignore[arg-type]
                intel=intel,
            )
            tmp.append((f, item["notes"]))
        tmp.sort(key=lambda t: (SEVERITY_ORDER[t[0].cvss.severity], -t[0].cvss.score, t[0].title))
        findings = []
        for i, (f, notes) in enumerate(tmp, start=1):
            f.id = f"VAPT-{i:03d}"
            d = f.model_dump(mode="json")
            d["_notes"] = notes
            findings.append(d)
        return {"findings": findings}

    def review_gate_node(state: State) -> dict:
        summary = [
            {
                "id": f["id"],
                "title": f["title"],
                "severity": f["severity"],
                "needs_review": f["enriched"]["needs_human_review"],
                "notes": f["_notes"],
            }
            for f in state["findings"]
        ]
        decision = interrupt({"action": "review_findings", "findings": summary})
        approved = set(decision.get("approved_ids", []))
        _audit(
            "vapt.review",
            {
                "engagement": state["context"]["engagement"]["id"],
                "reviewer": decision.get("reviewer"),
                "approved": sorted(approved),
            },
        )
        return {"review": decision}

    def assemble_node(state: State) -> dict:
        c = state["context"]
        s = get_settings()
        approved = set(state["review"].get("approved_ids", []))
        findings = []
        for fd in state["findings"]:
            fd = {
                k: v
                for k, v in fd.items()
                if k
                not in (
                    "cvss",
                    "severity",
                    "severity_color",
                    "title",
                    "affected_assets",
                    "evidence",
                    "cwe_str",
                    "cve_str",
                    "owasp",
                    "_notes",
                )
            }
            f = Finding.model_validate(fd)
            f.reviewer_approved = f.id in approved
            if f.reviewer_approved:
                f.enriched.needs_human_review = (
                    False  # a person has now reviewed the flagged items (logged in audit)
                )
            findings.append(f)
        eng = Engagement.model_validate({**c["engagement"], "reviewer_name": state["review"].get("reviewer")})
        base = Report(
            client=Client.model_validate(c["client"]),
            engagement=eng,
            scope=[ScopeItem.model_validate(sc) for sc in c.get("scope", [])],
            findings=findings,
            limitations=c.get("limitations", []),
            provenance={
                "offline_mode": s.offline,
                "scrub_evidence_secrets": s.scrub_evidence_secrets,
                "enforce_four_eyes": s.enforce_four_eyes,
                "reviewer": state["review"].get("reviewer"),
                **compute_governance_checksums(),
            },
        )
        base.executive_summary = build_summary(base, deps.llm)
        if deps.persist:
            save_report(deps.ctx, base)
        _audit("vapt.assemble", {"engagement": eng.id, "findings": len(findings)})
        return {"report": base.model_dump(mode="json")}

    g = StateGraph(State)
    g.add_node("enrich", enrich_node)
    g.add_node("assign_ids", assign_ids_node)
    g.add_node("review_gate", review_gate_node)
    g.add_node("assemble", assemble_node)
    g.add_edge(START, "enrich")
    g.add_edge("enrich", "assign_ids")
    g.add_edge("assign_ids", "review_gate")
    g.add_edge("review_gate", "assemble")
    g.add_edge("assemble", END)
    return g.compile(checkpointer=checkpointer or MemorySaver())


def postgres_checkpointer():
    """Durable checkpoints (survive restarts and multi-day approvals). Use as a context manager:
        with postgres_checkpointer() as cp:  graph = build_graph(deps, cp)
    Call cp.setup() once on first use. Needs the `persist` extra and a running Postgres."""
    from langgraph.checkpoint.postgres import PostgresSaver

    from aai.core.config import get_settings

    return PostgresSaver.from_conn_string(get_settings().admin_database_url)
