"""Offline LLM Ops & Governance API routes."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from aai.agents.vapt.flywheel import promote_to_library, summarize_corrections
from aai.api.deps import get_tenant, require_roles
from aai.core.benchmark import benchmark_models, inspect_hardware, load_agent_routing
from aai.core.eval_ops import run_all_agent_evals, run_golden_suite
from aai.core.governance import (
    build_governance_evidence_pack,
    collect_model_inventory,
    collect_rule_manifest,
    enforce_retention_policy,
    rollback_model_tier,
    verify_airgap_compliance,
    verify_network_isolation,
)
from aai.core.llm import read_llm_telemetry, summarize_llm_telemetry
from aai.core.tenancy import TenantContext

router = APIRouter(prefix="/governance", tags=["governance"])


class PromoteRequest(BaseModel):
    engagement_id: str
    finding_id: str
    slug: str


class ModelRollbackRequest(BaseModel):
    tier: str
    target_model: str


@router.get("/status")
def governance_status(ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))]):
    ctx.require()
    return {
        "airgap_status": verify_airgap_compliance(),
        "model_inventory": collect_model_inventory(),
        "agent_routing": load_agent_routing().get("agent_routing", {}),
        "hardware": inspect_hardware(),
        "rule_manifest": collect_rule_manifest(),
        "llm_telemetry_summary": summarize_llm_telemetry(),
    }


@router.post("/benchmark")
def governance_benchmark(
    ctx: Annotated[TenantContext, Depends(require_roles("admin"))],
    live: bool = False,
    all_agents: bool = False,
):
    ctx.require()
    return benchmark_models(live=live, all_agents=all_agents)


@router.post("/eval")
def governance_eval(
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    all_agents: bool = True,
    live: bool = False,
):
    ctx.require()
    rep, path = (
        run_all_agent_evals(live=live, tag="portal")
        if all_agents
        else run_golden_suite(live=live, tag="portal")
    )
    rep["report_file"] = str(path)
    return rep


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


@router.get("/network-isolation")
def governance_network_isolation(
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    probe_external: bool = True,
):
    ctx.require()
    return verify_network_isolation(probe_external=probe_external)


@router.post("/model-rollback")
def governance_model_rollback(
    body: ModelRollbackRequest,
    ctx: Annotated[TenantContext, Depends(require_roles("admin"))],
):
    try:
        return rollback_model_tier(body.tier, body.target_model, ctx=ctx)
    except KeyError as e:
        raise HTTPException(404, str(e)) from e


@router.post("/retention")
def governance_retention(
    ctx: Annotated[TenantContext, Depends(require_roles("admin"))],
    max_age_days: int | None = None,
    dry_run: bool = True,
):
    return enforce_retention_policy(ctx, max_age_days=max_age_days, dry_run=dry_run)
