from fastapi.testclient import TestClient

from aai.api.main import app
from aai.core.config import get_settings


def test_api_ingest_scrubs_and_audits(monkeypatch, fixtures, tmp_path):
    monkeypatch.setenv("AAI_DEV_TOKENS", '{"tok-acme-123": "acme"}')
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        client = TestClient(app)
        xml_bytes = (fixtures / "burp_sample.xml").read_bytes()
        resp = client.post(
            "/vapt/ingest",
            headers={"Authorization": "Bearer tok-acme-123"},
            files={"file": ("burp_sample.xml", xml_bytes, "application/xml")},
        )
        assert resp.status_code == 200
        findings = resp.json()["findings"]
        assert len(findings) == 2
        req = findings[0]["evidence"][0]["request"]
        assert "[SECRET_REDACTED]" in req and "abcdef1234567890" not in req

        intel_resp = client.get(
            "/vapt/intel/CVE-2024-0001",
            headers={"Authorization": "Bearer tok-acme-123"},
        )
        assert intel_resp.status_code == 200
        assert intel_resp.json()["cve"] == "CVE-2024-0001"
    finally:
        get_settings.cache_clear()
