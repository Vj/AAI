"""Vetted finding library: YAML write-ups matched by CWE first, then title keywords."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import AliasChoices, BaseModel, Field

from aai.core.config import get_settings
from aai.schemas.vapt import RawFinding, Reference


class LibraryEntry(BaseModel):
    id: str
    title: str
    cwe: list[str] = []
    # accepts either `match_titles` or the older `keywords` key in YAML
    match_titles: list[str] = Field(
        default_factory=list, validation_alias=AliasChoices("match_titles", "keywords")
    )
    owasp: str | None = None
    default_cvss_vector: str
    description: str
    business_impact: str
    remediation: str
    remediation_code: str | None = None
    remediation_code_lang: str | None = None
    references: list[Reference] = Field(default_factory=list)


class FindingLibrary:
    def __init__(self, entries: list[LibraryEntry]):
        self.entries = entries

    @classmethod
    def load(cls, directory: Path | None = None) -> FindingLibrary:
        d = directory or (get_settings().data_dir / "finding_library")
        if not d.is_dir():
            return cls([])
        entries = [
            LibraryEntry.model_validate(yaml.safe_load(p.read_text(encoding="utf-8")))
            for p in sorted(d.glob("*.yaml"))
        ]
        return cls(entries)

    def get(self, entry_id: str) -> LibraryEntry | None:
        return next((e for e in self.entries if e.id == entry_id), None)

    def match(self, raw: RawFinding) -> LibraryEntry | None:
        cwes = {c.upper() for c in (raw.cwe or [])}
        for e in self.entries:
            if cwes & {c.upper() for c in e.cwe}:
                return e
        title = raw.title.lower()
        for e in self.entries:
            if any(k.lower() in title for k in e.match_titles):
                return e
        return None
