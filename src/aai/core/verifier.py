"""Independent AI Accuracy & Verification Engine (Section 6).
Validates deterministic math, citations, rule status, and evidence coverage separately from LLM confidence."""

from __future__ import annotations

from datetime import timedelta
from typing import Literal

from pydantic import BaseModel, Field

from aai.core.dlp import scan_text_for_dlp
from aai.schemas.compliance import ComplianceAssessment, ControlStatus
from aai.schemas.contracts import ContractReviewReport
from aai.schemas.incident import IncidentDraft
from aai.schemas.redteam import RedTeamReport
from aai.schemas.vapt import Report
from aai.schemas.vciso import VCISODigest
from aai.scoring.cvss import score_vector


class VerificationCheck(BaseModel):
    name: str
    passed: bool
    detail: str
    severity: Literal["blocker", "warning", "info"] = "info"


class VerificationReport(BaseModel):
    agent_id: str
    subject_id: str
    passed: bool
    can_approve: bool
    evidence_coverage_score: float = Field(ge=0.0, le=1.0)
    reported_ai_confidence: str | None = None
    checks: list[VerificationCheck] = Field(default_factory=list)
    blockers: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _finalize(
    agent_id: str,
    subject_id: str,
    coverage: float,
    checks: list[VerificationCheck],
    ai_conf: str | None = None,
) -> VerificationReport:
    blockers = [f"{c.name}: {c.detail}" for c in checks if not c.passed and c.severity == "blocker"]
    warnings = [f"{c.name}: {c.detail}" for c in checks if not c.passed and c.severity == "warning"]
    return VerificationReport(
        agent_id=agent_id,
        subject_id=subject_id,
        passed=not blockers and not warnings,
        can_approve=not blockers,
        evidence_coverage_score=round(max(0.0, min(1.0, coverage)), 3),
        reported_ai_confidence=ai_conf,
        checks=checks,
        blockers=blockers,
        warnings=warnings,
    )


def verify_vapt_report(report: Report) -> VerificationReport:
    checks: list[VerificationCheck] = []
    total = len(report.findings)
    with_ev = sum(1 for f in report.findings if f.raw.evidence)
    coverage = (with_ev / total) if total else 1.0

    # 1. Deterministic CVSS math verification
    cvss_ok = True
    for f in report.findings:
        try:
            score, sev = score_vector(f.enriched.cvss_vector)
            if abs(score - f.cvss.score) > 0.01 or sev.value != f.severity:
                cvss_ok = False
        except Exception:
            cvss_ok = False
    checks.append(
        VerificationCheck(
            name="deterministic_cvss_math",
            passed=cvss_ok,
            detail="All CVSS vectors score cleanly and match finding severities."
            if cvss_ok
            else "CVSS mismatch detected.",
            severity="blocker",
        )
    )

    # 2. Release blockers & 4-eyes check
    r_blockers = report.release_blockers()
    checks.append(
        VerificationCheck(
            name="release_gate_and_four_eyes",
            passed=not r_blockers,
            detail="All findings approved and 4-eyes satisfied." if not r_blockers else "; ".join(r_blockers),
            severity="blocker",
        )
    )

    # 3. DLP text scan on authored prose
    all_prose = " ".join(
        f"{f.enriched.description} {f.enriched.business_impact} {f.enriched.remediation}"
        for f in report.findings
    )
    dlp_hits = scan_text_for_dlp(all_prose)
    checks.append(
        VerificationCheck(
            name="dlp_text_hygiene",
            passed=not dlp_hits,
            detail="No leaked secrets or tokens in narrative." if not dlp_hits else "; ".join(dlp_hits),
            severity="blocker",
        )
    )

    # 4. Library / grounding citation check
    ungrounded = [
        f.id for f in report.findings if not f.enriched.finding_library_id and not f.enriched.source_chunk_ids
    ]
    checks.append(
        VerificationCheck(
            name="grounding_citations",
            passed=not ungrounded,
            detail="All findings cite a library entry or KB chunk."
            if not ungrounded
            else f"Model-authored without citation: {ungrounded}",
            severity="warning",
        )
    )

    # Distinguish AI-reported confidence from measured evidence coverage
    confs = [f.enriched.confidence for f in report.findings]
    ai_conf = "low" if "low" in confs else ("medium" if "medium" in confs else ("high" if confs else None))
    return _finalize("vapt", report.engagement.id, coverage, checks, ai_conf=ai_conf)


def verify_contract_report(
    report: ContractReviewReport, allow_unverified: bool = False
) -> VerificationReport:
    checks: list[VerificationCheck] = []
    blockers = report.release_blockers(allow_unverified=allow_unverified)
    checks.append(
        VerificationCheck(
            name="legal_verification_gate",
            passed=not blockers,
            detail="All referenced statutory rules verified." if not blockers else "; ".join(blockers),
            severity="blocker",
        )
    )
    missing_cite = [
        d.clause.clause_type for d in report.deviations if not d.rule_ref or not d.evidence.strip()
    ]
    checks.append(
        VerificationCheck(
            name="clause_citation_completeness",
            passed=not missing_cite,
            detail="Every deviation cites rule_ref and clause evidence."
            if not missing_cite
            else f"Uncited deviations: {missing_cite}",
            severity="blocker",
        )
    )
    cov = (
        sum(1 for d in report.deviations if d.evidence and d.evidence != "No evidence found")
        / len(report.deviations)
        if report.deviations
        else 1.0
    )
    return _finalize("contract", report.document_name, cov, checks)


def verify_compliance_assessment(assessment: ComplianceAssessment) -> VerificationReport:
    checks: list[VerificationCheck] = []
    # Recompute framework coverage independently
    math_ok = True
    for fw in assessment.frameworks:
        matched = [c for c in assessment.controls if fw.framework in c.control.mappings]
        cov_cnt = sum(1 for c in matched if c.status == ControlStatus.COVERED)
        expected_pct = round((cov_cnt / len(matched)) * 100.0, 1) if matched else 0.0
        if cov_cnt != fw.covered_controls or abs(expected_pct - fw.coverage_pct) > 0.1:
            math_ok = False
    checks.append(
        VerificationCheck(
            name="deterministic_framework_math",
            passed=math_ok,
            detail="Framework coverage percentages match verified controls."
            if math_ok
            else "Coverage calculation mismatch.",
            severity="blocker",
        )
    )
    unverified = [c.control.id for c in assessment.controls if c.status == ControlStatus.UNVERIFIED]
    checks.append(
        VerificationCheck(
            name="auditor_evidence_verification",
            passed=not unverified,
            detail="All submitted evidence verified."
            if not unverified
            else f"Unverified controls: {unverified}",
            severity="warning",
        )
    )
    total = len(assessment.controls)
    with_ev = sum(1 for c in assessment.controls if c.evidence_count > 0)
    return _finalize("grc", assessment.client_id, (with_ev / total) if total else 1.0, checks)


def verify_incident_draft(draft: IncidentDraft) -> VerificationReport:
    checks: list[VerificationCheck] = []
    expected_dl = draft.detected_at + timedelta(hours=draft.deadline_hours_rule)
    dl_ok = abs((expected_dl - draft.reporting_deadline).total_seconds()) < 1.0
    checks.append(
        VerificationCheck(
            name="cert_in_deadline_math",
            passed=dl_ok,
            detail="6-hour reporting deadline verified deterministically." if dl_ok else "Deadline mismatch.",
            severity="blocker",
        )
    )
    dlp_hits = scan_text_for_dlp(draft.markdown_draft)
    checks.append(
        VerificationCheck(
            name="ioc_secret_scrubbing",
            passed=not dlp_hits,
            detail="No unmasked secrets in incident draft." if not dlp_hits else "; ".join(dlp_hits),
            severity="blocker",
        )
    )
    checks.append(
        VerificationCheck(
            name="regulatory_rule_status",
            passed=draft.rule_status != "needs_legal_verification",
            detail=f"Rule status: {draft.rule_status}",
            severity="warning",
        )
    )
    return _finalize("incident", draft.incident_id, 1.0 if draft.scrubbed_iocs else 0.5, checks)


def verify_redteam_report(report: RedTeamReport) -> VerificationReport:
    checks: list[VerificationCheck] = []
    total = len(report.timeline)
    expected_rate = round((report.metrics.detected_steps / total) * 100.0, 1) if total else 0.0
    math_ok = (
        total == report.metrics.total_steps and abs(expected_rate - report.metrics.detection_rate_pct) <= 0.1
    )
    checks.append(
        VerificationCheck(
            name="detection_metrics_math",
            passed=math_ok,
            detail="Timeline counts and detection rate match." if math_ok else "Metric mismatch.",
            severity="blocker",
        )
    )
    dlp_hits = scan_text_for_dlp(
        report.executive_narrative + " " + " ".join(s.evidence or "" for s in report.timeline)
    )
    checks.append(
        VerificationCheck(
            name="redteam_dlp_hygiene",
            passed=not dlp_hits,
            detail="No leaked secrets in Red Team report." if not dlp_hits else "; ".join(dlp_hits),
            severity="blocker",
        )
    )
    ev_cov = (sum(1 for s in report.timeline if s.evidence) / total) if total else 1.0
    return _finalize("redteam", report.engagement_id, ev_cov, checks)


def verify_vciso_digest(digest: VCISODigest) -> VerificationReport:
    checks: list[VerificationCheck] = []
    sla_cnt = sum(1 for r in digest.risk_register if r.sla_breached)
    math_ok = sla_cnt == digest.sla_breached_count and len(digest.risk_register) == digest.total_open
    checks.append(
        VerificationCheck(
            name="sla_register_consistency",
            passed=math_ok,
            detail="Open risk count and SLA breach totals match." if math_ok else "Register totals mismatch.",
            severity="blocker",
        )
    )
    return _finalize("vciso", digest.client_id, 1.0 if digest.engagements_analyzed else 0.0, checks)
