import json

from fastapi.testclient import TestClient

from aai.api.main import app
from aai.core.config import get_settings
from aai.ingestion.router import ingest
from aai.rendering.vapt_exports import export_findings_csv
from aai.schemas.vapt import Report, SourceTool


def test_nuclei_and_manual_ingestion(tmp_path):
    nuclei = tmp_path / "nuclei.jsonl"
    nuclei.write_text(
        json.dumps(
            {
                "template-id": "exposed-panel",
                "matched-at": "https://portal.example.test/admin",
                "info": {
                    "name": "Admin Panel Exposed",
                    "severity": "medium",
                    "classification": {"cwe-id": ["CWE-284"], "cve-id": ["CVE-2024-1111"]},
                },
                "curl-command": "curl https://portal.example.test/admin",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    nf = ingest(nuclei)
    assert len(nf) == 1
    assert nf[0].source_tool == SourceTool.WEB_SCANNER and nf[0].cwe == ["CWE-284"]

    manual = tmp_path / "manual.yaml"
    manual.write_text(
        "findings:\n"
        "  - title: Business Logic Bypass\n"
        "    target: https://app.example.test/checkout\n"
        "    severity: High\n"
        "    cwe: [CWE-862]\n"
        "    evidence:\n"
        "      - output: Replayed negative quantity parameter\n",
        encoding="utf-8",
    )
    mf = ingest(manual)
    assert len(mf) == 1 and mf[0].source_tool == SourceTool.MANUAL and mf[0].cwe == ["CWE-862"]


def test_csv_export_neutralizes_formulas(fixtures, tmp_path):
    rep = Report.model_validate(json.loads((fixtures / "sample_report.json").read_text(encoding="utf-8")))
    rep.findings[0].raw.title = "=cmd|'/C calc'!A0"
    out = export_findings_csv(rep, tmp_path / "out.csv")
    text = out.read_text(encoding="utf-8")
    assert "'=cmd|'/C calc'!A0" in text


def test_workbench_rbac_edit_corrections_and_docx(monkeypatch, fixtures, tmp_path):
    tokens = {
        "tok-cons": {"client_id": "acme", "role": "consultant", "actor": "Tester A"},
        "tok-rev": {"client_id": "acme", "role": "reviewer", "actor": "Reviewer X"},
    }
    monkeypatch.setenv("AAI_DEV_TOKENS", json.dumps(tokens))
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        client = TestClient(app)
        assert client.get("/vapt/ui").status_code == 200

        eng_text = (fixtures / "engagement.json").read_text(encoding="utf-8")
        xml_bytes = (fixtures / "burp_sample.xml").read_bytes()
        r = client.post(
            "/vapt/runs?stub=true",
            headers={"Authorization": "Bearer tok-cons"},
            files={"file": ("burp_sample.xml", xml_bytes, "application/xml")},
            data={"engagement_json": eng_text},
        )
        assert r.status_code == 200
        eid = r.json()["engagement_id"]
        assert len(r.json()["findings"]) == 2

        # Consultant cannot approve/edit via reviewer-gated route
        denied = client.patch(
            f"/vapt/runs/{eid}/findings/VAPT-001",
            headers={"Authorization": "Bearer tok-cons"},
            json={"reviewer_approved": True},
        )
        assert denied.status_code == 403

        # Reviewer edits description and approves both findings
        for fid in ("VAPT-001", "VAPT-002"):
            pr = client.patch(
                f"/vapt/runs/{eid}/findings/{fid}",
                headers={"Authorization": "Bearer tok-rev"},
                json={"description": f"Reviewed {fid} description", "reviewer_approved": True},
            )
            assert pr.status_code == 200 and pr.json()["reviewer_approved"] is True

        corr = (tmp_path / "data" / "outputs" / "acme" / "corrections.jsonl").read_text(encoding="utf-8")
        assert "Reviewed VAPT-001 description" in corr

        app_resp = client.post(
            f"/vapt/runs/{eid}/approve?stub=true",
            headers={"Authorization": "Bearer tok-rev"},
        )
        assert app_resp.status_code == 200

        docx_resp = client.get(f"/vapt/runs/{eid}/docx", headers={"Authorization": "Bearer tok-cons"})
        assert docx_resp.status_code == 200 and docx_resp.content[:2] == b"PK"
    finally:
        get_settings.cache_clear()
