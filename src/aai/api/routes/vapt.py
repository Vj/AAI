from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from aai.api.deps import get_tenant
from aai.core.audit import log_event
from aai.core.tenancy import TenantContext
from aai.ingestion.router import ingest

router = APIRouter(prefix="/vapt", tags=["vapt"])
MAX_UPLOAD = 50 * 1024 * 1024


@router.post("/ingest")
async def ingest_scan(file: UploadFile = File(...), ctx: TenantContext = Depends(get_tenant)):
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large")
    suffix = Path(file.filename or "scan").suffix.lower()
    if suffix not in {".xml", ".nessus", ".json", ".sarif"}:
        raise HTTPException(415, "Unsupported file type")
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=True) as tmp:
        tmp.write(data)
        tmp.flush()
        try:
            found = ingest(tmp.name)
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
    log_event(ctx, "vapt.ingest", file.filename or "", {"findings": len(found)})
    return {"findings": [f.model_dump(mode="json") for f in found]}
