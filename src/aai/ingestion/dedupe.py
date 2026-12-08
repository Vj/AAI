"""Merge the same issue found on many endpoints into ONE finding with an asset list. Runs before any LLM call."""

from __future__ import annotations

from urllib.parse import urlsplit

from aai.schemas.vapt import RawFinding

MAX_EVIDENCE_PER_FINDING = 3


def _key(f: RawFinding) -> tuple:
    return (f.source_tool.value, f.source_id or f.title.strip().lower(), tuple(sorted(f.cwe or [])))


def _host_key(identifier: str) -> str:
    ident = identifier.strip()
    if "://" in ident:
        parsed = urlsplit(ident)
        if parsed.hostname:
            return parsed.hostname.lower()
    return ident.split("/", 1)[0].split(":", 1)[0].lower()


def _merge_findings(target: RawFinding, other: RawFinding) -> None:
    seen = {(a.identifier, a.detail) for a in target.assets}
    for a in other.assets:
        if (a.identifier, a.detail) not in seen:
            target.assets.append(a)
            seen.add((a.identifier, a.detail))
    if len(target.evidence) < MAX_EVIDENCE_PER_FINDING:
        target.evidence.extend(other.evidence[: MAX_EVIDENCE_PER_FINDING - len(target.evidence)])
    if other.cve:
        target.cve = sorted({*(target.cve or []), *(c.upper() for c in other.cve)})
    if other.cwe:
        target.cwe = sorted({*(target.cwe or []), *(c.upper() for c in other.cwe)})
    if other.source_tool != target.source_tool:
        note = f"[also detected by {other.source_tool.value}: {other.title}]"
        desc = target.description_raw or ""
        if note not in desc:
            target.description_raw = f"{desc}\n{note}".strip()


def dedupe(findings: list[RawFinding]) -> list[RawFinding]:
    merged: dict[tuple, RawFinding] = {}
    for f in findings:
        k = _key(f)
        if k not in merged:
            merged[k] = f.model_copy(deep=True)
            continue
        _merge_findings(merged[k], f)
    return list(merged.values())


def correlate_cross_tool(findings: list[RawFinding]) -> list[RawFinding]:
    """Second-pass deduplication across tools sharing (host, CVE) or (host, CWE)."""
    merged: dict[tuple, RawFinding] = {}
    for f in findings:
        hosts = tuple(sorted({_host_key(a.identifier) for a in f.assets}))
        if f.cve:
            k: tuple = ("cve", hosts, tuple(sorted(c.upper() for c in f.cve)))
        elif f.cwe:
            k = ("cwe", hosts, tuple(sorted(c.upper() for c in f.cwe)))
        else:
            k = ("raw", f.source_tool.value, f.source_id or f.title.strip().lower(), hosts)
        if k not in merged:
            merged[k] = f.model_copy(deep=True)
            continue
        _merge_findings(merged[k], f)
    return list(merged.values())
