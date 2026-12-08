"""Contract review schemas (Phase 2): Clause -> PlaybookCheck -> Deviation -> Redline."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class ClauseRisk(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    OK = "ok"


class Clause(BaseModel):
    clause_type: str  # matches a key in configs/rules/contract_playbook.yaml
    section: str
    text: str
    page: int | None = None


class Deviation(BaseModel):
    clause: Clause
    risk: ClauseRisk
    rule_ref: str  # playbook key + rule version, for citation
    finding: str
    fallback_text: str | None = None
    suggested_replace_target: str | None = None
    needs_legal_verification: bool = False
    evidence: str = "No evidence found"  # never leave blank; never invent


class ContractReviewReport(BaseModel):
    document_name: str
    playbook_version: str
    clauses_reviewed: int
    deviations: list[Deviation] = Field(default_factory=list)
    legal_blockers: list[str] = Field(default_factory=list)
    summary: str = ""

    def release_blockers(self, allow_unverified: bool = False) -> list[str]:
        if allow_unverified:
            return []
        return list(self.legal_blockers)
