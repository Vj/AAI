"""Contract review and redline API routes (Phase 2)."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import FileResponse

from aai.agents.contracts.review import compare_contract_versions, review_contract_file
from aai.api.deps import get_tenant, require_roles
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.tenancy import TenantContext
from aai.rendering.redline import ContractReleaseBlocked, apply_redlines

router = APIRouter(prefix="/contracts", tags=["contracts"])
MAX_UPLOAD = 25 * 1024 * 1024


@router.post("/review")
async def review_contract(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large")
    suffix = Path(file.filename or "contract.txt").suffix.lower()
    if suffix not in {".docx", ".pdf", ".txt", ".md"}:
        raise HTTPException(415, "Unsupported contract file type (.docx, .pdf, .txt, .md)")
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp_path = Path(tmp.name)
    try:
        try:
            tmp.write(data)
        finally:
            tmp.close()
        report = review_contract_file(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    log_event(ctx, "contracts.review", file.filename or "", {"deviations": len(report.deviations)})
    return report.model_dump(mode="json")


@router.post("/redline")
async def redline_contract(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    allow_unverified: bool = False,
):
    data = await file.read()
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large")
    suffix = Path(file.filename or "contract.docx").suffix.lower()
    if suffix != ".docx":
        raise HTTPException(415, "Redline export requires a .docx file")
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp_path = Path(tmp.name)
    out_path = (
        get_settings().data_dir
        / "outputs"
        / ctx.client_id
        / f"redlined_{Path(file.filename or 'contract.docx').name}"
    )
    try:
        try:
            tmp.write(data)
        finally:
            tmp.close()
        report = review_contract_file(tmp_path)
        try:
            apply_redlines(tmp_path, report, out_path, author=ctx.actor, allow_unverified=allow_unverified)
        except ContractReleaseBlocked as e:
            raise HTTPException(409, str(e)) from e
    finally:
        tmp_path.unlink(missing_ok=True)
    log_event(ctx, "contracts.redline", file.filename or "", {"deviations": len(report.deviations)})
    return FileResponse(
        path=str(out_path),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        filename=out_path.name,
    )


@router.post("/compare")
async def api_compare_contracts(
    file_v1: Annotated[UploadFile, File(...)],
    file_v2: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    p1 = tempfile.NamedTemporaryFile(
        suffix=Path(file_v1.filename or "v1.docx").suffix or ".docx", delete=False
    )
    p2 = tempfile.NamedTemporaryFile(
        suffix=Path(file_v2.filename or "v2.docx").suffix or ".docx", delete=False
    )
    path1, path2 = Path(p1.name), Path(p2.name)
    try:
        try:
            p1.write(await file_v1.read())
            p2.write(await file_v2.read())
        finally:
            p1.close()
            p2.close()
        res = compare_contract_versions(path1, path2)
        log_event(ctx, "contracts.compare", detail={"new_deviations": len(res["new_deviations"])})
        return res
    finally:
        path1.unlink(missing_ok=True)
        path2.unlink(missing_ok=True)
