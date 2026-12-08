"""Central Agent Orchestrator & Unified Document Intelligence API routes."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from aai.agents.registry import build_default_tool_registry, default_agent_catalog
from aai.api.deps import get_tenant, require_roles
from aai.core.documents import compare_documents, process_document
from aai.core.orchestrator import AgentOrchestrator
from aai.core.tenancy import TenantContext, TenantError
from aai.retrieval.service import SharedKnowledgeService

router = APIRouter(tags=["orchestrator", "documents"])
_ORCH = AgentOrchestrator(build_default_tool_registry())


class PlanRequest(BaseModel):
    instruction: str
    params: dict[str, Any] = Field(default_factory=dict)


class ApproveRequest(BaseModel):
    approved: bool = True
    notes: str = ""


@router.get("/orchestrator/agents")
def list_agents(ctx: Annotated[TenantContext, Depends(get_tenant)]):
    ctx.require()
    return {"agents": [a.model_dump(mode="json") for a in default_agent_catalog().values()]}


@router.get("/orchestrator/tools")
def list_tools(ctx: Annotated[TenantContext, Depends(get_tenant)]):
    ctx.require()
    return {"tools": _ORCH.registry.specs()}


@router.get("/orchestrator/plans")
def list_plans(ctx: Annotated[TenantContext, Depends(get_tenant)]):
    return {"plan_ids": _ORCH.list_plans(ctx)}


@router.post("/orchestrator/plan")
def create_plan(body: PlanRequest, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    plan = _ORCH.plan(ctx, body.instruction, params=body.params)
    return plan.model_dump(mode="json")


@router.get("/orchestrator/plans/{plan_id}")
def get_plan(plan_id: str, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    try:
        return _ORCH.load_plan(ctx, plan_id).model_dump(mode="json")
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e


@router.post("/orchestrator/plans/{plan_id}/execute")
def execute_plan(
    plan_id: str,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    use_kb: bool = False,
    include_org_shared: bool = True,
):
    try:
        return _ORCH.execute(ctx, plan_id, use_kb=use_kb, include_org_shared=include_org_shared).model_dump(
            mode="json"
        )
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e


@router.post("/orchestrator/plans/{plan_id}/approve")
def approve_plan(
    plan_id: str,
    body: ApproveRequest,
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
):
    try:
        return _ORCH.approve(ctx, plan_id, approved=body.approved, notes=body.notes).model_dump(mode="json")
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    except ValueError as e:
        raise HTTPException(409, str(e)) from e


@router.post("/orchestrator/plans/{plan_id}/cancel")
def cancel_plan(plan_id: str, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    try:
        return _ORCH.cancel(ctx, plan_id).model_dump(mode="json")
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    except ValueError as e:
        raise HTTPException(409, str(e)) from e


@router.post("/documents/extract")
async def api_extract_document(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    version: str = "1.0",
    use_ocr: bool = False,
):
    ctx.require()
    data = await file.read()
    suffix = Path(file.filename or "doc.txt").suffix.lower() or ".txt"
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp_path = Path(tmp.name)
    try:
        try:
            tmp.write(data)
        finally:
            tmp.close()
        doc = process_document(tmp_path, version=version, use_ocr=use_ocr)
        doc.metadata.filename = file.filename or doc.metadata.filename
        return doc.model_dump(mode="json")
    finally:
        tmp_path.unlink(missing_ok=True)


@router.post("/documents/compare")
async def api_compare_documents(
    file_v1: Annotated[UploadFile, File(...)],
    file_v2: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    ctx.require()
    p1 = tempfile.NamedTemporaryFile(suffix=Path(file_v1.filename or "v1.txt").suffix or ".txt", delete=False)
    p2 = tempfile.NamedTemporaryFile(suffix=Path(file_v2.filename or "v2.txt").suffix or ".txt", delete=False)
    path1, path2 = Path(p1.name), Path(p2.name)
    try:
        try:
            p1.write(await file_v1.read())
            p2.write(await file_v2.read())
        finally:
            p1.close()
            p2.close()
        diff = compare_documents(path1, path2)
        diff.v1_name = file_v1.filename or diff.v1_name
        diff.v2_name = file_v2.filename or diff.v2_name
        return diff.model_dump(mode="json")
    finally:
        path1.unlink(missing_ok=True)
        path2.unlink(missing_ok=True)


@router.post("/kb/index")
async def api_kb_index(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    domain: str = "vapt",
    version: str = "1.0",
    doc_type: str = "reference",
    shared_org: bool = False,
    use_ocr: bool = False,
):
    ctx.require()
    data = await file.read()
    suffix = Path(file.filename or "kb.txt").suffix.lower() or ".txt"
    tmp_dir = Path(tempfile.mkdtemp(prefix="aai_kb_"))
    safe_name = Path(file.filename or f"upload{suffix}").name
    tmp_path = tmp_dir / safe_name
    try:
        tmp_path.write_bytes(data)
        return SharedKnowledgeService().ingest_local_kb(
            ctx,
            domain=domain,
            target=tmp_path,
            version=version,
            doc_type=doc_type,
            shared_org=shared_org,
            use_ocr=use_ocr,
        )
    except PermissionError as e:
        raise HTTPException(403, str(e)) from e
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    finally:
        tmp_path.unlink(missing_ok=True)
        tmp_dir.rmdir() if tmp_dir.exists() else None


@router.get("/kb/search")
def api_kb_search(
    q: str,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    domain: str = "vapt",
    k: int = 6,
    include_org_shared: bool = True,
):
    try:
        return SharedKnowledgeService().search(
            ctx, domain=domain, query=q, k=k, include_org_shared=include_org_shared
        )
    except TenantError as e:
        raise HTTPException(400, str(e)) from e


@router.get("/kb/documents")
def api_kb_documents(
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    domain: str | None = None,
    include_org_shared: bool = True,
):
    try:
        return {
            "documents": SharedKnowledgeService().list_documents(
                ctx, domain=domain, include_org_shared=include_org_shared
            )
        }
    except TenantError as e:
        raise HTTPException(400, str(e)) from e
