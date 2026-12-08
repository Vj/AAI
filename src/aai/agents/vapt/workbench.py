"""Stateful VAPT workbench persistence (tenant-scoped JSON files under data/outputs/<client>/runs/ + optional Postgres)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from pydantic import BaseModel

from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.library import FindingLibrary
from aai.agents.vapt.store import compute_governance_checksums, record_correction, save_report
from aai.agents.vapt.summary import build_summary
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.llm import StubLLM, get_llm
from aai.core.redaction import scrub_raw_evidence
from aai.core.tenancy import TenantContext
from aai.schemas.vapt import (
    SEVERITY_ORDER,
    Client,
    Engagement,
    Finding,
    FindingStatus,
    RawFinding,
    Report,
    ScopeItem,
    ThreatIntel,
)
from aai.scoring.intel import lookup_cve_intel

_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")


class FindingPatch(BaseModel):
    description: str | None = None
    business_impact: str | None = None
    remediation: str | None = None
    remediation_code: str | None = None
    steps_to_reproduce: list[str] | None = None
    cvss_vector: str | None = None
    status: FindingStatus | None = None
    retest_notes: str | None = None
    reviewer_approved: bool | None = None


def _run_path(ctx: TenantContext, engagement_id: str) -> Path:
    ctx.require()
    if not _SAFE_ID.fullmatch(engagement_id):
        raise ValueError(f"Invalid engagement_id {engagement_id!r}")
    return get_settings().data_dir / "outputs" / ctx.client_id / "runs" / f"{engagement_id}.json"


def _corrections_path(ctx: TenantContext) -> Path:
    ctx.require()
    return get_settings().data_dir / "outputs" / ctx.client_id / "corrections.jsonl"


def _job_path(ctx: TenantContext, job_id: str) -> Path:
    ctx.require()
    if not _SAFE_ID.fullmatch(job_id):
        raise ValueError(f"Invalid job_id {job_id!r}")
    return get_settings().data_dir / "outputs" / ctx.client_id / "jobs" / f"{job_id}.json"


def create_job_record(ctx: TenantContext, engagement_id: str, total_findings: int) -> dict:
    job_id = f"job-{uuid.uuid4().hex[:12]}"
    rec = {
        "job_id": job_id,
        "client_id": ctx.client_id,
        "engagement_id": engagement_id,
        "status": "queued",
        "total_findings": total_findings,
        "processed_findings": 0,
        "created_at": datetime.now(UTC).isoformat(),
        "updated_at": datetime.now(UTC).isoformat(),
        "error": None,
    }
    p = _job_path(ctx, job_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


def update_job_record(ctx: TenantContext, job_id: str, **updates) -> dict:
    p = _job_path(ctx, job_id)
    rec = json.loads(p.read_text(encoding="utf-8"))
    rec.update(updates)
    rec["updated_at"] = datetime.now(UTC).isoformat()
    p.write_text(json.dumps(rec, indent=2), encoding="utf-8")
    return rec


def load_job_record(ctx: TenantContext, job_id: str) -> dict:
    p = _job_path(ctx, job_id)
    if not p.exists():
        raise FileNotFoundError(f"Job {job_id!r} not found")
    return json.loads(p.read_text(encoding="utf-8"))


def _build_qdrant_retriever(ctx: TenantContext) -> Callable[[str], list[dict]] | None:
    try:
        from aai.retrieval.hybrid import retrieve
        from aai.retrieval.qdrant_store import TenantStore

        store = TenantStore()
        return lambda q: retrieve(store, ctx, "vapt", q, k=4)
    except Exception:
        return None


def create_run(
    ctx: TenantContext,
    context: dict,
    raw_findings: list[RawFinding],
    stub: bool = False,
    scrub: bool | None = None,
    use_rag: bool = False,
    retriever: Callable[[str], list[dict]] | None = None,
    progress_cb: Callable[[int], None] | None = None,
) -> dict:
    s = get_settings()
    do_scrub = s.scrub_evidence_secrets if scrub is None else scrub
    llm = StubLLM() if stub else get_llm()
    lib = FindingLibrary.load()
    extra_terms = context.get("redact_terms")
    active_retriever = retriever or (_build_qdrant_retriever(ctx) if use_rag else None)

    tmp: list[tuple[Finding, list[str]]] = []
    for idx, raw in enumerate(raw_findings, start=1):
        if do_scrub:
            raw = scrub_raw_evidence(raw)
        fields, notes = enrich_finding(
            raw, lib.match(raw), llm, extra_terms=extra_terms, retriever=active_retriever
        )
        intel = [ThreatIntel.model_validate(x) for x in lookup_cve_intel(raw.cve)]
        tmp.append((Finding(id="TMP", raw=raw, enriched=fields, intel=intel), notes))
        if progress_cb is not None:
            progress_cb(idx)
    tmp.sort(key=lambda t: (SEVERITY_ORDER[t[0].cvss.severity], -t[0].cvss.score, t[0].title))

    findings: list[Finding] = []
    notes_map: dict[str, list[str]] = {}
    for idx, (f, notes) in enumerate(tmp, start=1):
        f.id = f"VAPT-{idx:03d}"
        findings.append(f)
        notes_map[f.id] = notes

    eng_id = context["engagement"]["id"]
    run = {
        "client_id": ctx.client_id,
        "engagement_id": eng_id,
        "context": context,
        "findings": [f.model_dump(mode="json") for f in findings],
        "notes": notes_map,
        "report": None,
    }
    p = _run_path(ctx, eng_id)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(run, indent=2), encoding="utf-8")
    log_event(ctx, "vapt.run.create", resource=eng_id, detail={"findings": len(findings), "stub": stub})
    return run


def load_run(ctx: TenantContext, engagement_id: str) -> dict:
    p = _run_path(ctx, engagement_id)
    if not p.exists():
        raise FileNotFoundError(f"Engagement run {engagement_id!r} not found")
    return json.loads(p.read_text(encoding="utf-8"))


def list_runs(ctx: TenantContext) -> list[str]:
    ctx.require()
    runs_dir = get_settings().data_dir / "outputs" / ctx.client_id / "runs"
    if not runs_dir.exists():
        return []
    return sorted(p.stem for p in runs_dir.glob("*.json"))


def patch_finding(
    ctx: TenantContext,
    engagement_id: str,
    finding_id: str,
    patch: FindingPatch,
    persist_db: bool = False,
) -> dict:
    run = load_run(ctx, engagement_id)
    updated_entry: dict | None = None
    edits: list[dict] = []

    for i, fd in enumerate(run["findings"]):
        if fd["id"] != finding_id:
            continue
        f = Finding.model_validate(fd)

        def _rec(field_name: str, old_val, new_val):
            if old_val != new_val:
                edits.append(
                    {
                        "ts": datetime.now(UTC).isoformat(),
                        "client_id": ctx.client_id,
                        "engagement_id": engagement_id,
                        "finding_id": finding_id,
                        "field": field_name,
                        "before": None if old_val is None else str(old_val),
                        "after": None if new_val is None else str(new_val),
                        "edited_by": ctx.actor,
                    }
                )

        for ef_name in (
            "description",
            "business_impact",
            "remediation",
            "remediation_code",
            "steps_to_reproduce",
            "cvss_vector",
        ):
            new_v = getattr(patch, ef_name)
            if new_v is not None:
                old_v = getattr(f.enriched, ef_name)
                _rec(ef_name, old_v, new_v)
                setattr(f.enriched, ef_name, new_v)

        if patch.status is not None:
            _rec("status", f.status.value, patch.status.value)
            f.status = patch.status
        if patch.retest_notes is not None:
            _rec("retest_notes", f.retest_notes, patch.retest_notes)
            f.retest_notes = patch.retest_notes
        if patch.reviewer_approved is not None:
            _rec("reviewer_approved", f.reviewer_approved, patch.reviewer_approved)
            f.reviewer_approved = patch.reviewer_approved
            if f.reviewer_approved:
                f.enriched.needs_human_review = False

        # Re-validate computed fields (e.g. CVSS vector syntax)
        Finding.model_validate(f.model_dump(mode="json"))
        updated_entry = f.model_dump(mode="json")
        run["findings"][i] = updated_entry
        break

    if updated_entry is None:
        raise KeyError(f"Finding {finding_id!r} not found in {engagement_id!r}")

    if edits:
        cp = _corrections_path(ctx)
        cp.parent.mkdir(parents=True, exist_ok=True)
        with cp.open("a", encoding="utf-8") as cf:
            for e in edits:
                cf.write(json.dumps(e) + "\n")
                if persist_db:
                    record_correction(
                        ctx, e["finding_id"], e["field"], e["before"], e["after"], e["edited_by"]
                    )

    _run_path(ctx, engagement_id).write_text(json.dumps(run, indent=2), encoding="utf-8")
    log_event(
        ctx,
        "vapt.finding.edit",
        resource=f"{engagement_id}/{finding_id}",
        detail={"fields": [e["field"] for e in edits]},
    )
    return updated_entry


def approve_run(
    ctx: TenantContext,
    engagement_id: str,
    reviewer: str | None = None,
    stub: bool = False,
    persist_db: bool = False,
) -> Report:
    s = get_settings()
    run = load_run(ctx, engagement_id)
    c = run["context"]
    rev_name = reviewer or ctx.actor
    findings = [Finding.model_validate(fd) for fd in run["findings"]]
    eng = Engagement.model_validate({**c["engagement"], "reviewer_name": rev_name})
    report = Report(
        client=Client.model_validate(c["client"]),
        engagement=eng,
        scope=[ScopeItem.model_validate(sc) for sc in c.get("scope", [])],
        findings=findings,
        limitations=c.get("limitations", []),
        provenance={
            "offline_mode": s.offline,
            "scrub_evidence_secrets": s.scrub_evidence_secrets,
            "enforce_four_eyes": s.enforce_four_eyes,
            "reviewer": rev_name,
            **compute_governance_checksums(),
        },
    )
    llm = StubLLM() if stub else get_llm()
    report.executive_summary = build_summary(report, llm)
    blockers = report.release_blockers()
    if blockers:
        raise ValueError("Release blocked: " + "; ".join(blockers))

    run["report"] = report.model_dump(mode="json")
    _run_path(ctx, engagement_id).write_text(json.dumps(run, indent=2), encoding="utf-8")
    if persist_db:
        save_report(ctx, report)
    log_event(
        ctx,
        "vapt.run.approve",
        resource=engagement_id,
        detail={"reviewer": rev_name, "findings": len(findings)},
    )
    return report
