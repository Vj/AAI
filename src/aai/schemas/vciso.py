"""vCISO continuous risk register and executive digest schemas (Phase 4)."""

from __future__ import annotations

from datetime import date

from pydantic import BaseModel, Field


class SLAPolicy(BaseModel):
    days_by_severity: dict[str, int] = Field(
        default_factory=lambda: {
            "Critical": 7,
            "High": 30,
            "Medium": 90,
            "Low": 180,
            "Informational": 365,
        }
    )

    def sla_for(self, severity: str) -> int:
        return self.days_by_severity.get(severity, 90)


class RiskRegisterItem(BaseModel):
    risk_id: str
    finding_id: str
    engagement_id: str
    title: str
    severity: str
    cvss_score: float
    status: str
    first_seen: date
    age_days: int
    sla_days: int
    sla_breached: bool
    kev_listed: bool = False
    cwe: list[str] = Field(default_factory=list)
    assets_count: int = 1


class VCISODigest(BaseModel):
    client_id: str
    generated_on: date
    engagements_analyzed: int
    total_open: int
    total_fixed: int
    fix_rate_pct: float
    sla_breached_count: int
    kev_open_count: int
    top_cwes: dict[str, int] = Field(default_factory=dict)
    risk_register: list[RiskRegisterItem] = Field(default_factory=list)
    board_summary: str = ""
