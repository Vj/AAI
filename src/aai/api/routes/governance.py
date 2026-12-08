"""Offline LLM Ops & Governance API routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from aai.agents.vapt.flywheel import promote_to_library, summarize_corrections
from aai.api.deps import get_tenant, require_roles
from aai.core.governance import (
    build_governance_evidence_pack,
    collect_model_inventory,
    collect_rule_manifest,
    verify_airgap_compliance,
)
from aai.core.llm import read_llm_telemetry, summarize_llm_telemetry
from aai.core.tenancy import TenantContext

router = APIRouter(prefix="/governance", tags=["governance"])


class PromoteRequest(BaseModel):
    engagement_id: str
    finding_id: str
    slug: str


@router.get("/status")
def governance_status(ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))]):
    ctx.require()
    return {
        "airgap_status": verify_airgap_compliance(),
        "model_inventory": collect_model_inventory(),
        "rule_manifest": collect_rule_manifest(),
        "llm_telemetry_summary": summarize_llm_telemetry(),
    }


@router.get("/telemetry")
def governance_telemetry(
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    limit: int = 50,
):
    ctx.require()
    return {
        "summary": summarize_llm_telemetry(),
        "recent": [r.model_dump(mode="json") for r in read_llm_telemetry(limit=limit)],
    }


@router.get("/evidence-pack")
def governance_evidence_pack(
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    postgres: bool = False,
):
    return build_governance_evidence_pack(ctx, use_postgres=postgres)


@router.get("/corrections")
def governance_corrections(
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    persist_db: bool = False,
):
    return summarize_corrections(ctx, persist_db=persist_db)


@router.post("/promote")
def governance_promote(
    body: PromoteRequest,
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
):
    try:
        path = promote_to_library(ctx, body.engagement_id, body.finding_id, body.slug)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    except (KeyError, ValueError) as e:
        raise HTTPException(422, str(e)) from e
    return {"promoted_yaml": str(path)}
