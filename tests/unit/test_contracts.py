import json
import zipfile

import pytest
from docx import Document
from fastapi.testclient import TestClient

from aai.agents.contracts.review import review_contract_file
from aai.api.main import app
from aai.core.config import get_settings
from aai.rendering.redline import ContractReleaseBlocked, apply_redlines


def _make_sample_contract(path):
    doc = Document()
    doc.add_heading("1. Payment Terms", level=1)
    doc.add_paragraph("Client shall pay all valid invoices within 60 days of receipt.")
    doc.add_heading("2. Security Incident Notification", level=1)
    doc.add_paragraph("Supplier will notify Customer within 72 hours of confirming a security breach.")
    doc.save(str(path))


def test_contract_review_and_redline_with_comments(tmp_path):
    src = tmp_path / "msa.docx"
    _make_sample_contract(src)

    report = review_contract_file(src)
    types = {d.clause.clause_type for d in report.deviations}
    assert types == {"payment_terms", "breach_notification", "limitation_of_liability"}
    assert report.legal_blockers  # cert_in_incident_reporting is still needs_legal_verification

    out = tmp_path / "msa_redlined.docx"
    with pytest.raises(ContractReleaseBlocked):
        apply_redlines(src, report, out, allow_unverified=False)

    apply_redlines(src, report, out, author="Staarken Legal", allow_unverified=True)
    assert out.exists()
    with zipfile.ZipFile(out) as zf:
        assert "word/comments.xml" in zf.namelist()
        doc_xml = zf.read("word/document.xml").decode("utf-8")
        assert "<w:del " in doc_xml and "<w:ins " in doc_xml
        assert "30 days" in doc_xml and "6 hours" in doc_xml


def test_contracts_api_review_and_redline(monkeypatch, tmp_path):
    tokens = {"tok-rev": {"client_id": "acme", "role": "reviewer", "actor": "Legal Lead"}}
    monkeypatch.setenv("AAI_DEV_TOKENS", json.dumps(tokens))
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        src = tmp_path / "msa.docx"
        _make_sample_contract(src)
        client = TestClient(app)
        resp = client.post(
            "/contracts/review",
            headers={"Authorization": "Bearer tok-rev"},
            files={
                "file": (
                    "msa.docx",
                    src.read_bytes(),
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )
            },
        )
        assert resp.status_code == 200
        assert len(resp.json()["deviations"]) == 3

        blocked = client.post(
            "/contracts/redline",
            headers={"Authorization": "Bearer tok-rev"},
            files={
                "file": (
                    "msa.docx",
                    src.read_bytes(),
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )
            },
        )
        assert blocked.status_code == 409

        ok = client.post(
            "/contracts/redline?allow_unverified=true",
            headers={"Authorization": "Bearer tok-rev"},
            files={
                "file": (
                    "msa.docx",
                    src.read_bytes(),
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                )
            },
        )
        assert ok.status_code == 200 and ok.content[:2] == b"PK"
    finally:
        get_settings.cache_clear()
