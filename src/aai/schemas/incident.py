"""CERT-In 6-hour incident triage and notification schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class IncidentInput(BaseModel):
    incident_id: str
    client_name: str
    detected_at: datetime
    reported_at: datetime | None = None
    summary: str
    affected_systems: list[str] = Field(default_factory=list)
    indicators: list[str] = Field(default_factory=list)
    log_excerpt: str = ""


class IncidentDraft(BaseModel):
    incident_id: str
    client_name: str
    cert_in_category: str
    detected_at: datetime
    reporting_deadline: datetime
    hours_remaining: float
    deadline_hours_rule: float
    rule_ref: str
    rule_status: str
    affected_systems: list[str] = Field(default_factory=list)
    scrubbed_iocs: list[str] = Field(default_factory=list)
    preservation_checklist: list[str] = Field(default_factory=list)
    narrative: str = ""
    markdown_draft: str = ""
