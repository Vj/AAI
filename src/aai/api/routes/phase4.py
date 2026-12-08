"""Phase 4 API routes: Red Team reporting and vCISO continuous risk register."""

from __future__ import annotations

from datetime import date
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from aai.agents.redteam.report import build_redteam_report
from aai.agents.vciso.workflows import build_vciso_digest, load_reports_from_dir
from aai.api.deps import get_tenant
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.tenancy import TenantContext
from aai.schemas.redteam import RedTeamInput
from aai.schemas.vapt import Report

router = APIRouter(tags=["redteam", "vciso"])


@router.post("/redteam/report")
def api_redteam_report(
    body: RedTeamInput,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    report = build_redteam_report(body)
    log_event(
        ctx, "redteam.report", resource=body.engagement_id, detail={"steps": report.metrics.total_steps}
    )
    return report.model_dump(mode="json")


@router.get("/vciso/digest")
def api_vciso_digest(
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    as_of: date | None = None,
):
    runs_dir = get_settings().data_dir / "outputs" / ctx.client_id / "runs"
    reports: list[Report] = []
    if runs_dir.exists():
        import json

        for p in sorted(runs_dir.glob("*.json")):
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("report"):
                reports.append(Report.model_validate(data["report"]))
    if not reports:
        reports = load_reports_from_dir(get_settings().data_dir / "outputs" / ctx.client_id)
    if not reports:
        raise HTTPException(404, f"No approved reports found for client {ctx.client_id!r}")
    digest = build_vciso_digest(reports, client_id=ctx.client_id, as_of=as_of)
    log_event(
        ctx, "vciso.digest", detail={"engagements": digest.engagements_analyzed, "open": digest.total_open}
    )
    return digest.model_dump(mode="json")
