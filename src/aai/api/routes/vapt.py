from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from aai.api.deps import get_tenant
from aai.core.audit import log_event
from aai.core.tenancy import TenantContext
from aai.ingestion.router import ingest

router = APIRouter(prefix="/vapt", tags=["vapt"])
MAX_UPLOAD = 50 * 1024 * 1024


@router.post("/ingest")
async def ingest_scan(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    correlate: bool = False,
    scrub: bool = True,
):
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large")
    suffix = Path(file.filename or "scan").suffix.lower()
    if suffix not in {".xml", ".nessus", ".json", ".sarif"}:
        raise HTTPException(415, "Unsupported file type")
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp_path = Path(tmp.name)
    try:
        try:
            tmp.write(data)
        finally:
            tmp.close()
        try:
            found = ingest(tmp_path, correlate=correlate)
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
    finally:
        tmp_path.unlink(missing_ok=True)
    if scrub:
        from aai.core.redaction import scrub_raw_evidence
        found = [scrub_raw_evidence(f) for f in found]
    log_event(ctx, "vapt.ingest", file.filename or "", {"findings": len(found), "correlate": correlate})
    return {"findings": [f.model_dump(mode="json") for f in found]}


@router.get("/intel/{cve}")
def intel_lookup(cve: str, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    from aai.scoring.intel import lookup_cve_intel

    ctx.require()
    return lookup_cve_intel([cve])[0]
