"""Merge the same issue found on many endpoints into ONE finding with an asset list. Runs before any LLM call."""
from __future__ import annotations

from aai.schemas.vapt import RawFinding

MAX_EVIDENCE_PER_FINDING = 3


def _key(f: RawFinding) -> tuple:
    return (f.source_tool.value, f.source_id or f.title.strip().lower(), tuple(sorted(f.cwe or [])))


def dedupe(findings: list[RawFinding]) -> list[RawFinding]:
    merged: dict[tuple, RawFinding] = {}
    for f in findings:
        k = _key(f)
        if k not in merged:
            merged[k] = f.model_copy(deep=True)
            continue
        m = merged[k]
        seen = {(a.identifier, a.detail) for a in m.assets}
        for a in f.assets:
            if (a.identifier, a.detail) not in seen:
                m.assets.append(a)
                seen.add((a.identifier, a.detail))
        if len(m.evidence) < MAX_EVIDENCE_PER_FINDING:
            m.evidence.extend(f.evidence[: MAX_EVIDENCE_PER_FINDING - len(m.evidence)])
    return list(merged.values())
