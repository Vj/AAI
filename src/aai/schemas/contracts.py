"""Contract review schemas (Phase 2): Clause -> PlaybookCheck -> Deviation -> Redline."""
from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel


class ClauseRisk(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    OK = "ok"


class Clause(BaseModel):
    clause_type: str            # matches a key in configs/rules/contract_playbook.yaml
    section: str
    text: str
    page: int | None = None


class Deviation(BaseModel):
    clause: Clause
    risk: ClauseRisk
    rule_ref: str               # playbook key + rule version, for citation
    finding: str
    fallback_text: str | None = None
    evidence: str = "No evidence found"   # never leave blank; never invent
