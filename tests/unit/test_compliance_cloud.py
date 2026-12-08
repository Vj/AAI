import json
import zipfile

from fastapi.testclient import TestClient

from aai.agents.cloud.parsers import parse_cloud_scan
from aai.agents.compliance.crosswalk import assess_compliance
from aai.api.main import app
from aai.core.config import get_settings
from aai.rendering.xlsx import render_compliance_xlsx
from aai.schemas.compliance import ControlStatus, EvidenceItem
from aai.schemas.vapt import SourceTool


def test_cloud_parsers_prowler_scoutsuite_trivy(tmp_path):
    prowler = tmp_path / "prowler.json"
    prowler.write_text(
        json.dumps(
            [
                {
                    "CheckID": "s3_bucket_public_access",
                    "CheckTitle": "S3 bucket allows public access",
                    "Status": "FAIL",
                    "Severity": "critical",
                    "ResourceId": "arn:aws:s3:::acme-prod-dumps",
                    "ServiceName": "s3",
                    "Region": "ap-south-1",
                    "StatusExtended": "S3 bucket public-access block disabled",
                },
                {"CheckID": "s3_ok", "Status": "PASS", "Severity": "low", "ResourceId": "ok"},
            ]
        ),
        encoding="utf-8",
    )
    pf = parse_cloud_scan(prowler)
    assert len(pf) == 1 and pf[0].source_tool == SourceTool.CLOUD_SCANNER

    scout = tmp_path / "scoutsuite.js"
    scout.write_text(
        'scoutsuite_results = {"services": {"iam": {"findings": {"root-mfa": '
        '{"description": "Root account lacks MFA", "level": "danger", "flagged_items": 1, "items": ["root"]}}}}};',
        encoding="utf-8",
    )
    sf = parse_cloud_scan(scout)
    assert len(sf) == 1 and sf[0].tool_severity == "High"

    trivy = tmp_path / "trivy.json"
    trivy.write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "Dockerfile",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-5555",
                                "PkgName": "openssl",
                                "InstalledVersion": "1.0",
                                "FixedVersion": "1.1",
                                "Severity": "HIGH",
                                "CweIDs": ["CWE-327"],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    tf = parse_cloud_scan(trivy)
    assert len(tf) == 1 and tf[0].cve == ["CVE-2024-5555"]


def test_compliance_crosswalk_and_xlsx_generation(tmp_path):
    evidence = [
        EvidenceItem(control_id="CTRL-AC-01", description="MFA policy screenshot", verified=True),
        EvidenceItem(control_id="CTRL-LOG-01", description="SIEM retention export", verified=True),
        EvidenceItem(control_id="CTRL-IR-01", description="IR runbook draft", verified=False),
    ]
    prowler = tmp_path / "p.json"
    prowler.write_text(
        json.dumps(
            [
                {
                    "CheckID": "iam_root_mfa",
                    "CheckTitle": "IAM MFA missing on root-account",
                    "Status": "FAIL",
                    "Severity": "critical",
                    "ResourceId": "arn:aws:iam::123:root",
                }
            ]
        ),
        encoding="utf-8",
    )
    cloud_findings = parse_cloud_scan(prowler)

    res = assess_compliance(evidence, client_id="acme", findings=cloud_findings)
    by_id = {c.control.id: c for c in res.controls}
    assert by_id["CTRL-AC-01"].status == ControlStatus.PARTIAL
    assert by_id["CTRL-LOG-01"].status == ControlStatus.COVERED
    assert by_id["CTRL-IR-01"].status == ControlStatus.UNVERIFIED
    assert by_id["CTRL-BCK-01"].status == ControlStatus.GAP
    assert {fw.framework for fw in res.frameworks} == {"cert_in", "dpdp", "iso27001_2022", "soc2"}

    xlsx = render_compliance_xlsx(res, tmp_path / "crosswalk.xlsx")
    assert xlsx.exists()
    with zipfile.ZipFile(xlsx) as zf:
        names = set(zf.namelist())
        assert {
            "xl/workbook.xml",
            "xl/worksheets/sheet1.xml",
            "xl/worksheets/sheet2.xml",
            "xl/worksheets/sheet3.xml",
        } <= names
        sheet2 = zf.read("xl/worksheets/sheet2.xml").decode("utf-8")
        assert "CTRL-LOG-01" in sheet2 and "Covered" in sheet2


def test_compliance_and_cloud_api(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_DEV_TOKENS", '{"tok-acme": "acme"}')
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        client = TestClient(app)
        resp = client.post(
            "/compliance/xlsx",
            headers={"Authorization": "Bearer tok-acme"},
            json={"evidence": [{"control_id": "CTRL-LOG-01", "description": "SIEM logs", "verified": True}]},
        )
        assert resp.status_code == 200 and resp.content[:2] == b"PK"
    finally:
        get_settings.cache_clear()
