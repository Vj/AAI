"""Compliance crosswalk and read-only cloud audit API routes (Phase 3)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from aai.agents.cloud.parsers import parse_cloud_scan
from aai.agents.compliance.crosswalk import assess_compliance
from aai.agents.compliance.grc import build_grc_bundle
from aai.api.deps import get_tenant
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.tenancy import TenantContext
from aai.rendering.xlsx import render_compliance_xlsx
from aai.schemas.compliance import EvidenceItem
from aai.schemas.vapt import RawFinding

router = APIRouter(tags=["compliance", "cloud"])


class AssessRequest(BaseModel):
    evidence: list[EvidenceItem] = Field(default_factory=list)
    findings: list[RawFinding] = Field(default_factory=list)


@router.post("/compliance/assess")
def api_assess_compliance(
    body: AssessRequest,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    res = assess_compliance(body.evidence, client_id=ctx.client_id, findings=body.findings)
    log_event(
        ctx, "compliance.assess", detail={"controls": len(res.controls), "evidence": len(body.evidence)}
    )
    return res.model_dump(mode="json")


@router.post("/grc/bundle")
def api_grc_bundle(
    body: AssessRequest,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    res = assess_compliance(body.evidence, client_id=ctx.client_id, findings=body.findings)
    bundle = build_grc_bundle(res)
    log_event(ctx, "grc.bundle", detail={"readiness_pct": bundle.readiness_score_pct, "soa": len(bundle.soa)})
    return bundle.model_dump(mode="json")


@router.post("/compliance/xlsx")
def api_export_compliance_xlsx(
    body: AssessRequest,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    res = assess_compliance(body.evidence, client_id=ctx.client_id, findings=body.findings)
    out = get_settings().data_dir / "outputs" / ctx.client_id / "compliance_crosswalk.xlsx"
    render_compliance_xlsx(res, out)
    log_event(ctx, "compliance.xlsx", resource=out.name, detail={"controls": len(res.controls)})
    return FileResponse(
        path=str(out),
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        filename=out.name,
    )


@router.post("/cloud/ingest")
async def api_cloud_ingest(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    data = await file.read()
    suffix = Path(file.filename or "cloud.json").suffix.lower()
    if suffix not in {".json", ".jsonl", ".js", ".sarif"}:
        raise HTTPException(415, "Unsupported cloud scan file type")
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp_path = Path(tmp.name)
    try:
        try:
            tmp.write(data)
        finally:
            tmp.close()
        try:
            found = parse_cloud_scan(tmp_path)
        except (ValueError, json.JSONDecodeError) as e:
            raise HTTPException(422, str(e)) from e
    finally:
        tmp_path.unlink(missing_ok=True)
    log_event(ctx, "cloud.ingest", file.filename or "", {"findings": len(found)})
    return {"findings": [f.model_dump(mode="json") for f in found]}
