"""End to end with StubLLM: scan -> graph -> human gate -> Report -> docx."""
import json

from docx import Document
from langgraph.types import Command

from aai.agents.vapt.graph import Deps, build_graph
from aai.agents.vapt.library import FindingLibrary
from aai.core.audit import JsonlSink
from aai.core.llm import StubLLM
from aai.core.tenancy import TenantContext
from aai.ingestion.router import ingest
from aai.rendering.vapt_docx import ReleaseBlocked, render_docx
from aai.schemas.vapt import Report

import pytest


def _run(fixtures, engagement_ctx, tmp_path, approve=True):
    deps = Deps(llm=StubLLM(), library=FindingLibrary.load(), ctx=TenantContext("acme"), audit=False)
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
    out = render_docx(report, tmp_path / "r.docx")
    text = "\n".join(p.text for p in Document(str(out)).paragraphs)
    assert "{{" not in text and "{%" not in text
    assert "VAPT-001" in text


def test_injection_in_scan_forces_review(fixtures, engagement_ctx, tmp_path):
    payload, _ = _run(fixtures, engagement_ctx, tmp_path)
    sqli = payload["findings"][0]
    assert sqli["needs_review"] and any("injection" in n for n in sqli["notes"])


def test_unapproved_report_cannot_render(fixtures, engagement_ctx, tmp_path):
    _, report = _run(fixtures, engagement_ctx, tmp_path, approve=False)
    with pytest.raises(ReleaseBlocked):
        render_docx(report, tmp_path / "blocked.docx")
