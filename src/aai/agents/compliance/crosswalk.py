"""Compliance crosswalk engine (Phase 3): maps one evidence item across ISO 27001, SOC 2, DPDP, CERT-In."""

from __future__ import annotations

import yaml
from pydantic import BaseModel, Field

from aai.core.config import get_settings
from aai.schemas.compliance import (
    ComplianceAssessment,
    Control,
    ControlAssessment,
    ControlStatus,
    EvidenceItem,
    FrameworkCoverage,
)
from aai.schemas.vapt import RawFinding


class ControlCatalog(BaseModel):
    version: str
    controls: list[Control] = Field(default_factory=list)

    @classmethod
    def load(cls, path=None) -> ControlCatalog:
        p = path or (get_settings().configs_dir / "crosswalk" / "controls.yaml")
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
        return cls.model_validate(data)


def _matches_control(ctrl: Control, finding: RawFinding) -> bool:
    ctrl_cwes = {c.upper() for c in ctrl.cwe_hints}
    f_cwes = {c.upper() for c in (finding.cwe or [])}
    if ctrl_cwes & f_cwes:
        return True
    blob = " ".join([finding.title, finding.source_id or "", finding.description_raw or ""]).lower()
    return any(tag.lower() in blob for tag in ctrl.cloud_tags)


def assess_compliance(
    evidence: list[EvidenceItem],
    client_id: str = "default",
    findings: list[RawFinding] | None = None,
    catalog: ControlCatalog | None = None,
) -> ComplianceAssessment:
    cat = catalog or ControlCatalog.load()
    by_ctrl: dict[str, list[EvidenceItem]] = {}
    for ev in evidence:
        by_ctrl.setdefault(ev.control_id, []).append(ev)

    assessments: list[ControlAssessment] = []
    fw_totals: dict[str, list[int]] = {}  # framework -> [covered, total]

    for ctrl in cat.controls:
        evs = by_ctrl.get(ctrl.id, [])
        verified_cnt = sum(1 for e in evs if e.verified)
        matched_findings = [
            f"{f.source_tool.value}:{f.title}" for f in (findings or []) if _matches_control(ctrl, f)
        ]

        if not evs:
            status = ControlStatus.GAP
            reason = (
                f"No evidence submitted; {len(matched_findings)} related technical finding(s) detected."
                if matched_findings
                else "No evidence submitted for this control."
            )
        elif matched_findings:
            status = ControlStatus.PARTIAL
            reason = f"Evidence present, but {len(matched_findings)} open technical finding(s) contradict full compliance."
        elif verified_cnt == 0:
            status = ControlStatus.UNVERIFIED
            reason = "Evidence uploaded but not yet marked verified by an auditor."
        else:
            status = ControlStatus.COVERED
            reason = None

        assessments.append(
            ControlAssessment(
                control=ctrl,
                status=status,
                evidence_count=len(evs),
                verified_evidence_count=verified_cnt,
                related_findings=matched_findings,
                gap_reason=reason,
            )
        )

        for fw in ctrl.mappings:
            pair = fw_totals.setdefault(fw, [0, 0])
            pair[1] += 1
            if status == ControlStatus.COVERED:
                pair[0] += 1

    frameworks = [
        FrameworkCoverage(
            framework=fw,
            total_controls=tot,
            covered_controls=cov,
            coverage_pct=round((cov / tot) * 100.0, 1) if tot else 0.0,
        )
        for fw, (cov, tot) in sorted(fw_totals.items())
    ]

    covered = sum(1 for a in assessments if a.status == ControlStatus.COVERED)
    gaps = sum(1 for a in assessments if a.status == ControlStatus.GAP)
    summary = (
        f"Assessed {len(assessments)} controls (catalog v{cat.version}) for {client_id}: "
        f"{covered} Covered, {gaps} Gaps, {len(assessments) - covered - gaps} Partial/Unverified."
    )
    return ComplianceAssessment(
        catalog_version=cat.version,
        client_id=client_id,
        controls=assessments,
        frameworks=frameworks,
        evidence_items=evidence,
        summary=summary,
    )
