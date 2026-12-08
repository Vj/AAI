"""Specialized Agent Registry and ToolRegistry allowlist wiring (Sections 3 & 5)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from aai.core.tools import ToolRegistry, ToolSpec


class AgentCapability(BaseModel):
    agent_id: str
    name: str
    description: str
    allowed_tools: list[str] = Field(default_factory=list)
    requires_human_approval: bool = True
    report_only: bool = True


# ---- Typed I/O Schemas for allowlisted tools ----
class PathInput(BaseModel):
    path: str
    correlate: bool = False


class DocExtractInput(BaseModel):
    path: str
    version: str = "1.0"
    use_ocr: bool = False


class TwoPathInput(BaseModel):
    path_v1: str
    path_v2: str


class CVEListInput(BaseModel):
    cves: list[str] = Field(default_factory=list)


class EmptyInput(BaseModel):
    pass


class FindingsInput(BaseModel):
    findings: list[dict[str, Any]] = Field(default_factory=list)


class AssessInput(BaseModel):
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[dict[str, Any]] = Field(default_factory=list)


class RedTeamPayloadInput(BaseModel):
    data: dict[str, Any]


class VCISOInput(BaseModel):
    reports_dir: str
    as_of: date | None = None


class IncidentPayloadInput(BaseModel):
    data: dict[str, Any]


class DictOutput(BaseModel):
    data: dict[str, Any] = Field(default_factory=dict)


class ListOutput(BaseModel):
    items: list[dict[str, Any]] = Field(default_factory=list)


def default_agent_catalog() -> dict[str, AgentCapability]:
    return {
        "vapt": AgentCapability(
            agent_id="vapt",
            name="VAPT Intelligence Agent",
            description="Ingests scans, correlates tools, analyses CVE/CVSS/KEV/EPSS, proposes attack paths, and prepares VAPT reports.",
            allowed_tools=[
                "vapt.ingest_scan",
                "vapt.suggest_attack_paths",
                "docs.extract",
                "intel.lookup_cve",
            ],
        ),
        "grc": AgentCapability(
            agent_id="grc",
            name="GRC & Compliance Agent",
            description="ISO 27001:2022 SoA, Risk Treatment Plan, CAPA tracking, and multi-framework crosswalk.",
            allowed_tools=["grc.assess_crosswalk", "grc.generate_bundle", "docs.extract"],
        ),
        "threat_intel": AgentCapability(
            agent_id="threat_intel",
            name="Threat Intelligence Agent",
            description="Offline KEV/EPSS intelligence correlation and feed status verification.",
            allowed_tools=["intel.lookup_cve", "intel.feed_status"],
            requires_human_approval=False,
        ),
        "contract": AgentCapability(
            agent_id="contract",
            name="Contract Intelligence Agent",
            description="Analyses MSA/NDA/DPA playbooks, version diffs, legal gates, and tracked redlines.",
            allowed_tools=[
                "contract.review_file",
                "contract.compare_versions",
                "docs.extract",
                "docs.compare",
            ],
        ),
        "redteam": AgentCapability(
            agent_id="redteam",
            name="Red Team Intelligence Agent",
            description="Report-only MITRE ATT&CK timelines, MTTD metrics, detection gaps, and attack graphs.",
            allowed_tools=["redteam.build_report"],
            report_only=True,
        ),
        "vciso": AgentCapability(
            agent_id="vciso",
            name="vCISO Intelligence Agent",
            description="Consolidates approved findings into risk registers, SLA trackers, and executive digests.",
            allowed_tools=["vciso.build_digest", "grc.assess_crosswalk"],
        ),
        "incident": AgentCapability(
            agent_id="incident",
            name="CERT-In Incident Triage Agent",
            description="Drafts 6-hour CERT-In incident notifications and 180-day log preservation checklists.",
            allowed_tools=["incident.draft_certin", "intel.lookup_cve", "docs.extract"],
        ),
    }


def build_default_tool_registry() -> ToolRegistry:
    reg = ToolRegistry()

    def _doc_extract(ctx, inp: DocExtractInput) -> DictOutput:
        from aai.core.documents import process_document

        doc = process_document(inp.path, version=inp.version, use_ocr=inp.use_ocr)
        return DictOutput(data=doc.model_dump(mode="json"))

    def _doc_compare(ctx, inp: TwoPathInput) -> DictOutput:
        from aai.core.documents import compare_documents

        return DictOutput(data=compare_documents(inp.path_v1, inp.path_v2).model_dump(mode="json"))

    def _intel_lookup(ctx, inp: CVEListInput) -> ListOutput:
        from aai.scoring.intel import lookup_cve_intel

        return ListOutput(items=lookup_cve_intel(inp.cves))

    def _intel_status(ctx, _inp: EmptyInput) -> DictOutput:
        from aai.core.config import get_settings
        from aai.scoring.intel import load_epss, load_kev

        s = get_settings()
        return DictOutput(
            data={
                "offline": s.offline,
                "kev_entries": len(load_kev()),
                "epss_entries": len(load_epss()),
                "kev_cached": (s.intel_dir / "kev.json").exists(),
                "epss_cached": (s.intel_dir / "epss.json").exists(),
            }
        )

    def _vapt_ingest(ctx, inp: PathInput) -> ListOutput:
        from aai.core.redaction import scrub_raw_evidence
        from aai.ingestion.router import ingest

        found = [scrub_raw_evidence(f) for f in ingest(inp.path, correlate=inp.correlate)]
        return ListOutput(items=[f.model_dump(mode="json") for f in found])

    def _vapt_attack_paths(ctx, inp: FindingsInput) -> ListOutput:
        from aai.agents.vapt.attack_paths import suggest_attack_paths
        from aai.schemas.vapt import RawFinding

        raws = [RawFinding.model_validate(x) for x in inp.findings]
        return ListOutput(items=[p.model_dump(mode="json") for p in suggest_attack_paths(raws)])

    def _grc_assess(ctx, inp: AssessInput) -> DictOutput:
        from aai.agents.compliance.crosswalk import assess_compliance
        from aai.schemas.compliance import EvidenceItem
        from aai.schemas.vapt import RawFinding

        ev = [EvidenceItem.model_validate(x) for x in inp.evidence]
        fs = [RawFinding.model_validate(x) for x in inp.findings] if inp.findings else None
        res = assess_compliance(ev, client_id=ctx.client_id, findings=fs)
        return DictOutput(data=res.model_dump(mode="json"))

    def _grc_bundle(ctx, inp: AssessInput) -> DictOutput:
        from aai.agents.compliance.crosswalk import assess_compliance
        from aai.agents.compliance.grc import build_grc_bundle
        from aai.schemas.compliance import EvidenceItem
        from aai.schemas.vapt import RawFinding

        ev = [EvidenceItem.model_validate(x) for x in inp.evidence]
        fs = [RawFinding.model_validate(x) for x in inp.findings] if inp.findings else None
        res = assess_compliance(ev, client_id=ctx.client_id, findings=fs)
        return DictOutput(data=build_grc_bundle(res).model_dump(mode="json"))

    def _contract_review(ctx, inp: PathInput) -> DictOutput:
        from aai.agents.contracts.review import review_contract_file

        return DictOutput(data=review_contract_file(inp.path).model_dump(mode="json"))

    def _contract_compare(ctx, inp: TwoPathInput) -> DictOutput:
        from aai.agents.contracts.review import compare_contract_versions

        return DictOutput(data=compare_contract_versions(inp.path_v1, inp.path_v2))

    def _redteam_report(ctx, inp: RedTeamPayloadInput) -> DictOutput:
        from aai.agents.redteam.report import build_redteam_report
        from aai.schemas.redteam import RedTeamInput

        return DictOutput(
            data=build_redteam_report(RedTeamInput.model_validate(inp.data)).model_dump(mode="json")
        )

    def _vciso_digest(ctx, inp: VCISOInput) -> DictOutput:
        from aai.agents.vciso.workflows import build_vciso_digest, load_reports_from_dir

        reps = load_reports_from_dir(Path(inp.reports_dir))
        return DictOutput(
            data=build_vciso_digest(reps, client_id=ctx.client_id, as_of=inp.as_of).model_dump(mode="json")
        )

    def _incident_draft(ctx, inp: IncidentPayloadInput) -> DictOutput:
        from aai.agents.incident.triage import draft_cert_in_incident
        from aai.schemas.incident import IncidentInput

        return DictOutput(
            data=draft_cert_in_incident(IncidentInput.model_validate(inp.data)).model_dump(mode="json")
        )

    reg.register(
        ToolSpec(
            name="docs.extract",
            description="Extract text, tables, metadata, and chunks.",
            agent_owner="vapt",
            input_schema="DocExtractInput",
            output_schema="DictOutput",
        ),
        DocExtractInput,
        DictOutput,
        _doc_extract,
        allowed_agents={"vapt", "grc", "contract", "incident"},
    )
    reg.register(
        ToolSpec(
            name="docs.compare",
            description="Diff two document versions.",
            agent_owner="contract",
            input_schema="TwoPathInput",
            output_schema="DictOutput",
        ),
        TwoPathInput,
        DictOutput,
        _doc_compare,
        allowed_agents={"contract", "grc"},
    )
    reg.register(
        ToolSpec(
            name="intel.lookup_cve",
            description="Offline KEV + EPSS lookup.",
            agent_owner="threat_intel",
            input_schema="CVEListInput",
            output_schema="ListOutput",
        ),
        CVEListInput,
        ListOutput,
        _intel_lookup,
        allowed_agents={"threat_intel", "vapt", "incident"},
    )
    reg.register(
        ToolSpec(
            name="intel.feed_status",
            description="Inspect offline threat-intel cache timestamps/counts.",
            agent_owner="threat_intel",
            input_schema="EmptyInput",
            output_schema="DictOutput",
        ),
        EmptyInput,
        DictOutput,
        _intel_status,
        allowed_agents={"threat_intel"},
    )
    reg.register(
        ToolSpec(
            name="vapt.ingest_scan",
            description="Parse and correlate vulnerability scanner outputs.",
            agent_owner="vapt",
            input_schema="PathInput",
            output_schema="ListOutput",
        ),
        PathInput,
        ListOutput,
        _vapt_ingest,
        allowed_agents={"vapt"},
    )
    reg.register(
        ToolSpec(
            name="vapt.suggest_attack_paths",
            description="Synthesize advisory attack chains from findings.",
            agent_owner="vapt",
            input_schema="FindingsInput",
            output_schema="ListOutput",
        ),
        FindingsInput,
        ListOutput,
        _vapt_attack_paths,
        allowed_agents={"vapt"},
    )
    reg.register(
        ToolSpec(
            name="grc.assess_crosswalk",
            description="Evaluate compliance coverage across frameworks.",
            agent_owner="grc",
            input_schema="AssessInput",
            output_schema="DictOutput",
        ),
        AssessInput,
        DictOutput,
        _grc_assess,
        allowed_agents={"grc", "vciso"},
    )
    reg.register(
        ToolSpec(
            name="grc.generate_bundle",
            description="Generate ISO 27001 SoA, RTP, CAPA, and audit checklist.",
            agent_owner="grc",
            input_schema="AssessInput",
            output_schema="DictOutput",
        ),
        AssessInput,
        DictOutput,
        _grc_bundle,
        allowed_agents={"grc"},
    )
    reg.register(
        ToolSpec(
            name="contract.review_file",
            description="Check contract against playbook and breach rules.",
            agent_owner="contract",
            input_schema="PathInput",
            output_schema="DictOutput",
        ),
        PathInput,
        DictOutput,
        _contract_review,
        allowed_agents={"contract"},
    )
    reg.register(
        ToolSpec(
            name="contract.compare_versions",
            description="Compare two contract versions and deviations.",
            agent_owner="contract",
            input_schema="TwoPathInput",
            output_schema="DictOutput",
        ),
        TwoPathInput,
        DictOutput,
        _contract_compare,
        allowed_agents={"contract"},
    )
    reg.register(
        ToolSpec(
            name="redteam.build_report",
            description="Build report-only Red Team timeline, MTTD, and Mermaid graph.",
            agent_owner="redteam",
            input_schema="RedTeamPayloadInput",
            output_schema="DictOutput",
        ),
        RedTeamPayloadInput,
        DictOutput,
        _redteam_report,
        allowed_agents={"redteam"},
    )
    reg.register(
        ToolSpec(
            name="vciso.build_digest",
            description="Consolidate client risk register and SLA breaches.",
            agent_owner="vciso",
            input_schema="VCISOInput",
            output_schema="DictOutput",
        ),
        VCISOInput,
        DictOutput,
        _vciso_digest,
        allowed_agents={"vciso"},
    )
    reg.register(
        ToolSpec(
            name="incident.draft_certin",
            description="Draft CERT-In 6h incident notice and 180d checklist.",
            agent_owner="incident",
            input_schema="IncidentPayloadInput",
            output_schema="DictOutput",
        ),
        IncidentPayloadInput,
        DictOutput,
        _incident_draft,
        allowed_agents={"incident"},
    )
    return reg
