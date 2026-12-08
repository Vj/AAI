"""
Enrichment: RawFinding (+ library baseline) -> EnrichedFields.
Pipeline: redact -> wrap untrusted -> LLM (schema-validated) -> restore tokens -> deterministic checks.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from aai.agents.vapt.library import LibraryEntry
from aai.core.llm import LLM
from aai.core.redaction import _IPV4, Redactor, injection_flags, wrap_untrusted
from aai.schemas.vapt import SEVERITY_ORDER, EnrichedFields, RawFinding, Severity
from aai.scoring.cvss import is_valid_vector, score_vector
from aai.scoring.intel import lookup_cve_intel

PROMPTS = Path(__file__).parent / "prompts"
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)
_TOOL_SEV = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
}


def _evidence_block(raw: RawFinding, red: Redactor) -> str:
    parts = []
    for ev in raw.evidence:
        parts.append(
            "\n".join(
                x
                for x in [
                    f"# {red.redact(ev.caption)}",
                    f"REQUEST:\n{red.redact(ev.request)}" if ev.request else "",
                    f"RESPONSE:\n{red.redact(ev.response)}" if ev.response else "",
                    f"OUTPUT:\n{red.redact(ev.output)}" if ev.output else "",
                ]
                if x
            )
        )
    return "\n\n".join(parts) or "(no evidence captured)"


def build_prompt(
    raw: RawFinding, lib: LibraryEntry | None, red: Redactor, chunks: list[dict] | None = None
) -> str:
    assets = "\n".join(
        f"- {red.redact(a.identifier)} ({a.asset_type.value}) {red.redact(a.detail or '')}"
        for a in raw.assets[:25]
    )
    baseline = "NONE (write from scratch, set confidence to low unless evidence is strong)"
    if lib:
        baseline = json.dumps(lib.model_dump(exclude={"references", "match_titles"}), indent=1)
    grounding = ""
    if chunks:
        formatted = "\n".join(
            f"- [{c.get('id', '')}] ({c.get('section') or c.get('doc_type') or 'context'}): "
            f"{red.redact(str(c.get('text', ''))[:1000])}"
            for c in chunks
        )
        grounding = f"\nGROUNDING CONTEXT (tenant-scoped):\n{wrap_untrusted(formatted, 'context')}\n"
    return (
        f"LIBRARY_ID: {lib.id if lib else 'NONE'}\n\n"
        f"APPROVED BASELINE:\n{baseline}\n\n"
        f"FINDING TITLE: {red.redact(raw.title)}\n"
        f"CWE: {', '.join(raw.cwe or []) or 'unknown'}   OWASP: {raw.owasp or 'unknown'}\n"
        f"TOOL-REPORTED SEVERITY (informational only): {raw.tool_severity or 'n/a'}\n"
        f"{grounding}\n"
        f"AFFECTED ASSETS:\n{wrap_untrusted(assets, 'assets')}\n\n"
        f"SCANNER DESCRIPTION:\n{wrap_untrusted(red.redact(raw.description_raw), 'description')}\n\n"
        f"EVIDENCE:\n{wrap_untrusted(_evidence_block(raw, red), 'evidence')}\n"
    )


def enrich_finding(
    raw: RawFinding,
    lib: LibraryEntry | None,
    llm: LLM,
    extra_terms: list[str] | None = None,
    retriever: Callable[[str], list[dict]] | None = None,
) -> tuple[EnrichedFields, list[str]]:
    """Returns (fields, notes). Notes explain why human review was forced."""
    red = Redactor(extra_terms=extra_terms or [])
    notes: list[str] = []

    inj = injection_flags(
        " ".join(
            [raw.description_raw or ""]
            + [(e.request or "") + (e.response or "") + (e.output or "") for e in raw.evidence]
        )
    )
    if inj:
        notes.append(f"possible prompt-injection text in scan data: {inj}")

    chunks: list[dict] = []
    if retriever is not None:
        query = " ".join([raw.title, *(raw.cwe or []), *(raw.cve or []), raw.description_raw or ""])[:500]
        chunks = retriever(query) or []
    allowed_chunk_ids = [str(c["id"]) for c in chunks if c.get("id") is not None]

    system = (PROMPTS / "enrich_system.md").read_text(encoding="utf-8")
    out = llm.structured("reason", EnrichedFields, system, build_prompt(raw, lib, red, chunks=chunks))

    # restore reversible tokens in every text field
    out.description = red.restore(out.description)
    out.business_impact = red.restore(out.business_impact)
    out.remediation = red.restore(out.remediation)
    out.remediation_code = red.restore(out.remediation_code) if out.remediation_code else None
    out.steps_to_reproduce = [red.restore(s) for s in out.steps_to_reproduce]
    if lib:
        out.finding_library_id = lib.id
    if allowed_chunk_ids:
        allowed_set = set(allowed_chunk_ids)
        kept = [cid for cid in out.source_chunk_ids if cid in allowed_set]
        out.source_chunk_ids = kept or allowed_chunk_ids
    else:
        out.source_chunk_ids = []

    # deterministic guards
    allowed_cves = {c.upper() for c in (raw.cve or [])}
    out_blob = " ".join([out.description, out.business_impact, out.remediation, *out.steps_to_reproduce])
    invented = {c.upper() for c in _CVE.findall(out_blob)} - allowed_cves
    if invented:
        notes.append(f"model mentioned CVE IDs not in scan data: {sorted(invented)}")

    allowed_blob = " ".join(
        [
            raw.title,
            raw.description_raw or "",
            *[f"{a.identifier} {a.detail or ''}" for a in raw.assets],
            *[f"{e.caption} {e.request or ''} {e.response or ''} {e.output or ''}" for e in raw.evidence],
            *(
                [
                    lib.description,
                    lib.business_impact,
                    lib.remediation,
                    *(r.url or "" for r in lib.references),
                ]
                if lib
                else []
            ),
            *(str(c.get("text", "")) for c in chunks),
        ]
    )
    allowed_ips = set(_IPV4.findall(allowed_blob))
    invented_ips = set(_IPV4.findall(out_blob)) - allowed_ips
    if invented_ips:
        notes.append(f"model mentioned IP(s) not in scan data: {sorted(invented_ips)}")

    allowed_hosts = {
        (urlsplit(u).hostname or "").lower() for u in _URL_RE.findall(allowed_blob) if urlsplit(u).hostname
    }
    for a in raw.assets:
        h = (urlsplit(a.identifier).hostname or a.identifier.split("/")[0]).lower()
        if h:
            allowed_hosts.add(h)
    invented_hosts = sorted(
        {
            (urlsplit(u).hostname or "").lower()
            for u in _URL_RE.findall(out_blob)
            if urlsplit(u).hostname and (urlsplit(u).hostname or "").lower() not in allowed_hosts
        }
    )
    if invented_hosts:
        notes.append(f"model mentioned URL host(s) not in scan data: {invented_hosts}")
    if not is_valid_vector(out.cvss_vector):
        notes.append(f"invalid CVSS vector from model: {out.cvss_vector!r}")
        if lib:
            out.cvss_vector = lib.default_cvss_vector
            notes.append("fell back to library default vector")
    if is_valid_vector(out.cvss_vector) and raw.tool_severity:
        tool_sev = _TOOL_SEV.get(raw.tool_severity.strip().lower())
        _, cvss_sev = score_vector(out.cvss_vector)
        if tool_sev is not None and abs(SEVERITY_ORDER[cvss_sev] - SEVERITY_ORDER[tool_sev]) >= 2:
            notes.append(f"tool severity ({tool_sev.value}) differs from CVSS severity ({cvss_sev.value})")
    for intel_item in lookup_cve_intel(raw.cve):
        if intel_item["in_kev"]:
            notes.append(f"{intel_item['cve']} is in CISA KEV (actively exploited)")
    if out.confidence == "low":
        notes.append("model reported low confidence")
    if lib is None:
        notes.append("no vetted library entry matched; write-up is model-authored")
    if notes:
        out.needs_human_review = True
    return out, notes
