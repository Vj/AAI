"""End to end with StubLLM: scan -> graph -> human gate -> Report -> docx."""
import pytest
from docx import Document
from langgraph.types import Command

from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.graph import Deps, build_graph
from aai.agents.vapt.library import FindingLibrary
from aai.core.llm import StubLLM
from aai.core.tenancy import TenantContext
from aai.ingestion.router import ingest
from aai.rendering.vapt_docx import ReleaseBlocked, render_docx
from aai.schemas.vapt import RawFinding, Report


def _run(fixtures, engagement_ctx, tmp_path, approve=True, retriever=None):
    deps = Deps(
        llm=StubLLM(),
        library=FindingLibrary.load(),
        ctx=TenantContext("acme"),
        audit=False,
        retriever=retriever,
    )
    g = build_graph(deps)
    cfg = {"configurable": {"thread_id": "t1"}}
    raw = [f.model_dump(mode="json") for f in ingest(fixtures / "burp_sample.xml")]
    res = g.invoke({"raw": raw, "context": engagement_ctx}, cfg)
    payload = res["__interrupt__"][0].value
    ids = [f["id"] for f in payload["findings"]] if approve else []
    res = g.invoke(Command(resume={"reviewer": "Reviewer X", "approved_ids": ids}), cfg)
    return payload, Report.model_validate(res["report"])


def test_full_pipeline(fixtures, engagement_ctx, tmp_path):
    payload, report = _run(fixtures, engagement_ctx, tmp_path)
    assert [f["id"] for f in payload["findings"]] == ["VAPT-001", "VAPT-002"]
    assert payload["findings"][0]["severity"] == "Critical"        # score computed by code, not model
    assert report.executive_summary.overall_risk_rating.value == "Critical"
    assert report.release_blockers() == []
    assert report.provenance["offline_mode"] is True
    assert "models.yaml" in report.provenance["configs"]
    assert "enrich_system.md" in report.provenance["prompts"]

    req = report.findings[0].raw.evidence[0].request or ""
    assert "[SECRET_REDACTED]" in req and "abcdef1234567890" not in req

    out = render_docx(report, tmp_path / "r.docx")
    text = "\n".join(p.text for p in Document(str(out)).paragraphs)
    assert "{{" not in text and "{%" not in text
    assert "VAPT-001" in text
    assert "abcdef1234567890" not in text


def test_injection_in_scan_forces_review(fixtures, engagement_ctx, tmp_path):
    payload, _ = _run(fixtures, engagement_ctx, tmp_path)
    sqli = payload["findings"][0]
    assert sqli["needs_review"] and any("injection" in n for n in sqli["notes"])


def test_unapproved_report_cannot_render(fixtures, engagement_ctx, tmp_path):
    _, report = _run(fixtures, engagement_ctx, tmp_path, approve=False)
    with pytest.raises(ReleaseBlocked):
        render_docx(report, tmp_path / "blocked.docx")


def test_retriever_grounding_populates_chunk_ids():
    raw = RawFinding(
        source_tool="burp",
        title="SQL injection",
        assets=[{"identifier": "https://api.acme.example/v2/search", "asset_type": "api"}],
        cwe=["CWE-89"],
    )
    fields, _ = enrich_finding(
        raw,
        FindingLibrary.load().match(raw),
        StubLLM(),
        retriever=lambda _q: [{"id": "chunk-42", "section": "auth", "text": "Use pg parameterized queries."}],
    )
    assert fields.source_chunk_ids == ["chunk-42"]
