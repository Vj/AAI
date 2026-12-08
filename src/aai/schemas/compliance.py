"""Compliance schemas (Phase 3): Control -> Evidence -> Mapping across frameworks."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class ControlStatus(StrEnum):
    COVERED = "Covered"
    PARTIAL = "Partial"
    GAP = "Gap"
    UNVERIFIED = "Unverified Evidence"


class Control(BaseModel):
    id: str
    title: str
    category: str = "General"
    cwe_hints: list[str] = Field(default_factory=list)
    cloud_tags: list[str] = Field(default_factory=list)
    mappings: dict[str, list[str]] = Field(default_factory=dict)  # framework -> control ids
    verified_on: str | None = None


class EvidenceItem(BaseModel):
    control_id: str
    description: str
    artifact_path: str | None = None
    verified: bool = False


class ControlAssessment(BaseModel):
    control: Control
    status: ControlStatus
    evidence_count: int = 0
    verified_evidence_count: int = 0
    related_findings: list[str] = Field(default_factory=list)
    gap_reason: str | None = None


class FrameworkCoverage(BaseModel):
    framework: str
    total_controls: int
    covered_controls: int
    coverage_pct: float


class ComplianceAssessment(BaseModel):
    catalog_version: str
    client_id: str = "default"
    controls: list[ControlAssessment] = Field(default_factory=list)
    frameworks: list[FrameworkCoverage] = Field(default_factory=list)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    summary: str = ""
