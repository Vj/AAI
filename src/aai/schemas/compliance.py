"""Compliance schemas (Phase 3): Control -> Evidence -> Mapping across frameworks."""
from __future__ import annotations

from pydantic import BaseModel


class Control(BaseModel):
    id: str
    title: str
    mappings: dict[str, list[str]] = {}   # framework -> control ids


class EvidenceItem(BaseModel):
    control_id: str
    description: str
    artifact_path: str | None = None
    verified: bool = False
