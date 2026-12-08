"""Deterministic rule loaders for contract_playbook.yaml and breach_notification.yaml."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from aai.core.config import get_settings
from aai.schemas.contracts import ClauseRisk


class BreachRule(BaseModel):
    id: str
    jurisdiction: str
    source: str
    deadline_hours: int | float | None = None
    applies_to: str
    status: str = "needs_legal_verification"
    verified_on: str | None = None
    verified_by: str | None = None


class BreachRuleSet(BaseModel):
    version: str
    rules: list[BreachRule] = Field(default_factory=list)

    def get(self, rule_id: str) -> BreachRule | None:
        return next((r for r in self.rules if r.id == rule_id), None)

    @classmethod
    def load(cls, path: Path | None = None) -> BreachRuleSet:
        p = path or (get_settings().configs_dir / "rules" / "breach_notification.yaml")
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return cls.model_validate(data)


class PlaybookCheck(BaseModel):
    type: str
    field: str | None = None
    limit: float | int | None = None
    rule_id: str | None = None


class PlaybookClauseRule(BaseModel):
    check: PlaybookCheck
    severity_if_breached: ClauseRisk
    fallback: str


class ContractPlaybook(BaseModel):
    version: str
    clauses: dict[str, PlaybookClauseRule] = Field(default_factory=dict)

    @classmethod
    def load(cls, path: Path | None = None) -> ContractPlaybook:
        p = path or (get_settings().configs_dir / "rules" / "contract_playbook.yaml")
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return cls.model_validate(data)
