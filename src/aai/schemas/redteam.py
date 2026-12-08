"""Red Team reporting schemas (Phase 4): strictly report-only, no execution tools."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class ActionOutcome(StrEnum):
    SUCCESS = "success"
    BLOCKED = "blocked"
    DETECTED = "detected"


class AttackStep(BaseModel):
    step_id: str
    timestamp: datetime
    tactic: str
    technique_id: str = Field(description="MITRE ATT&CK ID, e.g. T1566.001")
    technique_name: str
    source_node: str
    target_node: str
    outcome: ActionOutcome = ActionOutcome.SUCCESS
    blue_team_detected: bool = False
    detection_latency_minutes: float | None = None
    control_bypassed: str | None = None
    evidence: str | None = None


class RedTeamInput(BaseModel):
    engagement_id: str
    client_name: str
    objective: str
    crown_jewels: list[str] = Field(default_factory=list)
    steps: list[AttackStep] = Field(min_length=1)


class DetectionMetrics(BaseModel):
    total_steps: int
    successful_steps: int
    detected_steps: int
    detection_rate_pct: float
    mean_time_to_detect_minutes: float | None = None


class RedTeamReport(BaseModel):
    engagement_id: str
    client_name: str
    objective: str
    metrics: DetectionMetrics
    tactic_breakdown: dict[str, int] = Field(default_factory=dict)
    attack_graph_mermaid: str = ""
    detection_gaps: list[str] = Field(default_factory=list)
    executive_narrative: str = ""
    timeline: list[AttackStep] = Field(default_factory=list)
