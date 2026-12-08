"""Self-hosted offline/LAN integration API routes (DefectDojo, Jira)."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from aai.agents.vapt.workbench import load_run
from aai.api.deps import require_roles
from aai.core.tenancy import TenantContext
from aai.integrations.tickets import push_tickets_local, write_ticket_outbox
from aai.schemas.vapt import Report

router = APIRouter(prefix="/integrations", tags=["integrations"])


class TicketExportRequest(BaseModel):
    engagement_id: str
    target: Literal["defectdojo", "jira"] = "defectdojo"
    project_key: str = "SEC"
    approved_only: bool = True
    push_url: str | None = None


@router.post("/tickets")
def export_tickets(
    body: TicketExportRequest,
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
):
    ctx.require()
    try:
        run = load_run(ctx, body.engagement_id)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    if not run.get("report"):
        raise HTTPException(409, "Approve/finalize the engagement report before exporting tickets")
    rep = Report.model_validate(run["report"])
    out = write_ticket_outbox(
        ctx, rep, target=body.target, project_key=body.project_key, approved_only=body.approved_only
    )
    if body.push_url:
        try:
            out["push"] = push_tickets_local(ctx, out, body.push_url)
        except RuntimeError as e:
            raise HTTPException(403, str(e)) from e
    return out
