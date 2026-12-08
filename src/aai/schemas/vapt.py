"""
Normalized VAPT schema for AAI.

Design rules
------------
1. Every scanner/tool adapter (Burp, Nessus, ZAP, Nmap, SARIF, APK tool, web scanner)
   emits `RawFinding`. Nothing downstream ever sees tool-specific formats.
2. The LLM only fills `EnrichedFields` (narrative text + a proposed CVSS *vector*).
   Score and severity are computed here, deterministically.
3. `Report` is the single object passed to docxtpl. Templates never compute anything.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, computed_field, field_validator, model_validator

try:  # pip install cvss
    from cvss import CVSS3, CVSS4
except ImportError:  # keeps schema importable without the lib; scoring then fails loudly
    CVSS3 = CVSS4 = None


# --------------------------------------------------------------------------- enums
class Severity(StrEnum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Informational"


class FindingStatus(StrEnum):
    OPEN = "Open"
    FIXED = "Fixed"  # verified in retest
    PARTIAL = "Partially Fixed"
    ACCEPTED = "Risk Accepted"
    NOT_RETESTED = "Not Retested"


class AssetType(StrEnum):
    WEB = "web"
    API = "api"
    MOBILE = "mobile"
    NETWORK = "network"
    CLOUD = "cloud"
    DRONE = "drone_uav"
    OTHER = "other"


class SourceTool(StrEnum):
    BURP = "burp"
    NESSUS = "nessus"
    ZAP = "zap"
    NMAP = "nmap"
    SARIF = "sarif"
    APK_STATIC = "apk_static"
    WEB_SCANNER = "web_scanner"
    CLOUD_SCANNER = "cloud_scanner"
    MANUAL = "manual"


# --------------------------------------------------------------------------- building blocks
class Asset(BaseModel):
    identifier: str = Field(description="URL, IP, hostname, package name, or component")
    asset_type: AssetType = AssetType.OTHER
    detail: str | None = Field(None, description="Parameter, port, endpoint, or file path")


class Evidence(BaseModel):
    caption: str
    request: str | None = None
    response: str | None = None
    output: str | None = Field(None, description="Tool output / console log / code snippet")
    screenshot_path: str | None = Field(None, description="Local path; rendered via InlineImage")


class Reference(BaseModel):
    label: str
    url: str | None = None


class ThreatIntel(BaseModel):
    cve: str
    in_kev: bool = False
    epss: float | None = None
    known_ransomware_use: str | None = None
    kev_due_date: str | None = None


class CVSSVector(BaseModel):
    """LLM proposes `vector`; everything else is computed."""

    vector: str = Field(description="e.g. CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    @field_validator("vector")
    @classmethod
    def _valid_vector(cls, v: str) -> str:
        v = v.strip()
        if not (v.startswith("CVSS:3.") or v.startswith("CVSS:4.0/")):
            raise ValueError("Vector must start with CVSS:3.x/ or CVSS:4.0/")
        if CVSS3 is None:
            raise RuntimeError("Install the `cvss` package to validate vectors")
        try:
            CVSS4(v) if v.startswith("CVSS:4.0/") else CVSS3(v)
        except Exception as e:
            raise ValueError(f"Malformed CVSS vector: {e}") from e
        return v

    @computed_field
    @property
    def score(self) -> float:
        if self.vector.startswith("CVSS:4.0/"):
            return float(CVSS4(self.vector).base_score)
        return float(CVSS3(self.vector).scores()[0])

    @computed_field
    @property
    def severity(self) -> Severity:
        return severity_from_score(self.score)


def severity_from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


SEVERITY_ORDER = {
    s: i
    for i, s in enumerate([Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO])
}

SEVERITY_COLOR = {  # hex, no '#': cell shading; all dark enough for white text
    Severity.CRITICAL: "7B1E1E",
    Severity.HIGH: "C0392B",
    Severity.MEDIUM: "D68910",
    Severity.LOW: "2E86C1",
    Severity.INFO: "7F8C8D",
}


# --------------------------------------------------------------------------- stage 1: adapter output
class RawFinding(BaseModel):
    """What a tool adapter emits. Facts only, no narrative."""

    source_tool: SourceTool
    source_id: str | None = Field(None, description="Plugin ID / rule ID / Burp issue type")
    title: str
    assets: list[Asset] = Field(min_length=1)
    cwe: list[str] | None = Field(None, description='e.g. ["CWE-89"]')
    cve: list[str] | None = None
    owasp: str | None = Field(None, description='e.g. "A03:2021 Injection"')
    tool_severity: str | None = Field(None, description="Severity as reported by tool, kept for audit")
    description_raw: str | None = None
    evidence: list[Evidence] = []

    @field_validator("cwe")
    @classmethod
    def _cwe_fmt(cls, v):
        if v:
            for c in v:
                if not c.upper().startswith("CWE-"):
                    raise ValueError(f"Bad CWE id: {c}")
        return v

    @field_validator("cve")
    @classmethod
    def _cve_fmt(cls, v):
        if v:
            import re

            for c in v:
                if not re.fullmatch(r"CVE-\d{4}-\d{4,}", c.upper()):
                    raise ValueError(f"Bad CVE id: {c}")
        return v


# --------------------------------------------------------------------------- stage 2: LLM output
class EnrichedFields(BaseModel):
    """The ONLY thing the LLM is allowed to author. Use as the structured-output schema."""

    description: str = Field(description="What the issue is, in the client's context")
    business_impact: str
    steps_to_reproduce: list[str] = Field(min_length=1)
    remediation: str
    remediation_code: str | None = Field(None, description="Fix snippet, if applicable")
    remediation_code_lang: str | None = None
    cvss_vector: str = Field(description="Proposed vector; scored by code, not by the model")
    finding_library_id: str | None = Field(
        None, description="ID of the vetted write-up this was adapted from, if any"
    )
    source_chunk_ids: list[str] = Field(
        default_factory=list, description="Qdrant chunk IDs used for grounding"
    )
    confidence: Literal["high", "medium", "low"] = "medium"
    needs_human_review: bool = False


# --------------------------------------------------------------------------- stage 3: final finding
class Finding(BaseModel):
    """Merged, validated, render-ready finding."""

    id: str = Field(description="Stable per-engagement ID, e.g. VAPT-001")
    raw: RawFinding
    enriched: EnrichedFields
    status: FindingStatus = FindingStatus.OPEN
    retest_notes: str | None = None
    previous_finding_id: str | None = Field(None, description="Link to prior engagement for retest tracking")
    intel: list[ThreatIntel] = Field(default_factory=list)
    reviewer_approved: bool = False

    @computed_field
    @property
    def cvss(self) -> CVSSVector:
        return CVSSVector(vector=self.enriched.cvss_vector)

    @computed_field
    @property
    def severity(self) -> str:
        return self.cvss.severity.value

    @computed_field
    @property
    def severity_color(self) -> str:
        return SEVERITY_COLOR[self.cvss.severity]

    # flattened accessors keep templates simple ({{ f.title }} not {{ f.raw.title }})
    @computed_field
    @property
    def title(self) -> str:
        return self.raw.title

    @computed_field
    @property
    def affected_assets(self) -> list[Asset]:
        return self.raw.assets

    @computed_field
    @property
    def evidence(self) -> list[Evidence]:
        return self.raw.evidence

    @computed_field
    @property
    def cwe_str(self) -> str:
        return ", ".join(self.raw.cwe or []) or "N/A"

    @computed_field
    @property
    def cve_str(self) -> str:
        return ", ".join(self.raw.cve or []) or "N/A"

    @computed_field
    @property
    def owasp(self) -> str:
        return self.raw.owasp or "N/A"


# --------------------------------------------------------------------------- report-level
class Client(BaseModel):
    name: str
    contact_name: str | None = None
    contact_email: str | None = None


class Engagement(BaseModel):
    id: str
    title: str = "Vulnerability Assessment & Penetration Testing Report"
    test_type: str = Field(description='e.g. "Web Application VAPT", "Network VAPT"')
    methodology: list[str] = Field(
        default_factory=lambda: ["OWASP Top 10", "OWASP ASVS", "PTES", "CVSS v3.1"]
    )
    start_date: date
    end_date: date
    report_date: date
    version: str = "1.0"
    classification: str = "Confidential"
    is_retest: bool = False
    tester_names: list[str] = []
    reviewer_name: str | None = None


class ScopeItem(BaseModel):
    target: str
    asset_type: AssetType = AssetType.OTHER
    notes: str | None = None
    in_scope: bool = True


class ExecutiveSummary(BaseModel):
    """Authored by LLM from computed stats ONLY (never from free text), so it cannot contradict the body."""

    overview: str
    key_risks: list[str]
    overall_risk_rating: Severity
    recommendation_themes: list[str]


class Report(BaseModel):
    client: Client
    engagement: Engagement
    scope: list[ScopeItem]
    findings: list[Finding]
    executive_summary: ExecutiveSummary | None = None
    limitations: list[str] = []
    appendix_references: list[Reference] = []
    provenance: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _sort_and_check(self):
        ids = [f.id for f in self.findings]
        if len(ids) != len(set(ids)):
            raise ValueError("Duplicate finding IDs")
        self.findings.sort(key=lambda f: (SEVERITY_ORDER[f.cvss.severity], -f.cvss.score, f.id))
        return self

    # ------ computed stats: the executive summary and charts read these
    @computed_field
    @property
    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity] += 1
        out["Total"] = len(self.findings)
        return out

    @computed_field
    @property
    def summary_rows(self) -> list[dict]:
        """One row per severity for the summary table (colors included)."""
        return [
            {"severity": s.value, "count": self.counts[s.value], "color": SEVERITY_COLOR[s]} for s in Severity
        ]

    @computed_field
    @property
    def owasp_breakdown(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.owasp] = out.get(f.owasp, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: -kv[1]))

    @computed_field
    @property
    def overall_rating(self) -> str:
        if self.executive_summary:
            return self.executive_summary.overall_risk_rating.value
        return self.findings[0].severity if self.findings else Severity.INFO.value

    def release_blockers(self, enforce_four_eyes: bool | None = None) -> list[str]:
        """Deterministic gate: call before rendering a deliverable."""
        if enforce_four_eyes is None:
            from aai.core.config import get_settings

            enforce_four_eyes = get_settings().enforce_four_eyes
        problems = []
        for f in self.findings:
            if not f.reviewer_approved:
                problems.append(f"{f.id}: not approved by reviewer")
            if f.enriched.needs_human_review:
                problems.append(f"{f.id}: flagged needs_human_review")
            if f.severity in ("Critical", "High") and not f.raw.evidence:
                problems.append(f"{f.id}: {f.severity} finding has no evidence")
        if enforce_four_eyes and self.engagement.reviewer_name and self.engagement.tester_names:
            testers = {t.strip().lower() for t in self.engagement.tester_names if t.strip()}
            if self.engagement.reviewer_name.strip().lower() in testers:
                problems.append("Separation of duties: reviewer cannot also be a tester")
        if not self.executive_summary:
            problems.append("Executive summary missing")
        return problems
