"""CERT-In 6-hour incident triage API route."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from aai.agents.incident.triage import draft_cert_in_incident
from aai.api.deps import get_tenant
from aai.core.audit import log_event
from aai.core.tenancy import TenantContext
from aai.schemas.incident import IncidentInput

router = APIRouter(prefix="/incident", tags=["incident"])


@router.post("/draft")
def api_draft_incident(
    body: IncidentInput,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    draft = draft_cert_in_incident(body)
    log_event(ctx, "incident.draft", resource=body.incident_id, detail={"category": draft.cert_in_category})
    return draft.model_dump(mode="json")
