"""GRC & ISO 27001:2022 deliverables: Statement of Applicability (SoA), Risk Treatment Plan (RTP), CAPA & Checklists."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from aai.schemas.compliance import ComplianceAssessment, ControlStatus


class SoAEntry(BaseModel):
    iso_control_id: str
    internal_control_id: str
    title: str
    applicable: bool = True
    justification: str
    implementation_status: str
    evidence_refs: list[str] = Field(default_factory=list)


class RiskTreatmentEntry(BaseModel):
    risk_id: str
    control_id: str
    title: str
    inherent_risk: Literal["Critical", "High", "Medium", "Low"]
    treatment_option: Literal["Mitigate", "Transfer", "Avoid", "Accept"] = "Mitigate"
    action_plan: str
    owner: str = "CISO / Control Owner"
    status: Literal["Open", "In Progress", "Closed"] = "Open"


class CAPAItem(BaseModel):
    capa_id: str
    control_id: str
    finding: str
    root_cause: str
    corrective_action: str
    preventive_action: str
    status: Literal["Open", "Closed"] = "Open"


class AuditChecklistItem(BaseModel):
    control_id: str
    iso_refs: list[str] = Field(default_factory=list)
    audit_question: str
    expected_evidence: str
    status: str


class GRCBundle(BaseModel):
    client_id: str
    catalog_version: str
    readiness_score_pct: float
    soa: list[SoAEntry] = Field(default_factory=list)
    risk_treatment_plan: list[RiskTreatmentEntry] = Field(default_factory=list)
    capa_items: list[CAPAItem] = Field(default_factory=list)
    audit_checklist: list[AuditChecklistItem] = Field(default_factory=list)


def build_grc_bundle(assessment: ComplianceAssessment) -> GRCBundle:
    soa: list[SoAEntry] = []
    rtp: list[RiskTreatmentEntry] = []
    capas: list[CAPAItem] = []
    checklist: list[AuditChecklistItem] = []

    ev_by_ctrl: dict[str, list[str]] = {}
    for ev in assessment.evidence_items:
        ev_by_ctrl.setdefault(ev.control_id, []).append(ev.artifact_path or ev.description)

    covered = 0
    for ca in assessment.controls:
        ctrl = ca.control
        if ca.status == ControlStatus.COVERED:
            covered += 1

        iso_refs = ctrl.mappings.get("iso27001_2022") or [ctrl.id]
        ev_refs = ev_by_ctrl.get(ctrl.id, [])
        for iso_ref in iso_refs:
            soa.append(
                SoAEntry(
                    iso_control_id=iso_ref,
                    internal_control_id=ctrl.id,
                    title=ctrl.title,
                    applicable=True,
                    justification="Applicable per Staarken baseline ISO 27001:2022 / regulatory scope.",
                    implementation_status=ca.status.value,
                    evidence_refs=ev_refs,
                )
            )

        checklist.append(
            AuditChecklistItem(
                control_id=ctrl.id,
                iso_refs=iso_refs,
                audit_question=f"Is '{ctrl.title}' implemented, enforced, and backed by current evidence?",
                expected_evidence=f"Verified artifact(s) for {ctrl.id} ({ctrl.category})",
                status=ca.status.value,
            )
        )

        if ca.status != ControlStatus.COVERED:
            inherent: Literal["Critical", "High", "Medium", "Low"] = (
                "High" if ca.status in (ControlStatus.GAP, ControlStatus.PARTIAL) else "Medium"
            )
            action = ca.gap_reason or f"Provide and verify control evidence for {ctrl.id}."
            rtp.append(
                RiskTreatmentEntry(
                    risk_id=f"RTP-{ctrl.id}",
                    control_id=ctrl.id,
                    title=ctrl.title,
                    inherent_risk=inherent,
                    treatment_option="Mitigate",
                    action_plan=action,
                    status="In Progress" if ca.status == ControlStatus.UNVERIFIED else "Open",
                )
            )
            capas.append(
                CAPAItem(
                    capa_id=f"CAPA-{len(capas) + 1:03d}",
                    control_id=ctrl.id,
                    finding=action,
                    root_cause="Missing verified evidence or open technical finding contradicting control.",
                    corrective_action=f"Remediate contradictions and upload current artifact for {ctrl.id}.",
                    preventive_action="Schedule quarterly automated compliance + cloud check verification.",
                    status="Open",
                )
            )

    total = len(assessment.controls)
    readiness = round((covered / total) * 100.0, 1) if total else 0.0
    return GRCBundle(
        client_id=assessment.client_id,
        catalog_version=assessment.catalog_version,
        readiness_score_pct=readiness,
        soa=soa,
        risk_treatment_plan=rtp,
        capa_items=capas,
        audit_checklist=checklist,
    )
