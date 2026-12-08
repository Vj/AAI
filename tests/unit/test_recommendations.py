import json
import zipfile
import zlib
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from aai.agents.contracts.pdf_extract import extract_text_from_pdf
from aai.agents.contracts.review import review_contract_file
from aai.agents.incident.triage import draft_cert_in_incident, render_incident_docx
from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.library import FindingLibrary
from aai.api.main import app
from aai.core.config import get_settings
from aai.core.dlp import scan_text_for_dlp, verify_docx_dlp
from aai.core.llm import LiteLLMClient
from aai.core.tenancy import TenantContext
from aai.rendering.charts import render_severity_chart
from aai.rendering.vapt_docx import ReleaseBlocked, render_docx
from aai.retrieval.indexer import chunk_text, index_path
from aai.schemas.incident import IncidentInput
from aai.schemas.vapt import Asset, EnrichedFields, RawFinding, Report, SourceTool


def _make_minimal_pdf(path, lines: list[str]) -> None:
    content = "BT\n/F1 12 Tf\n72 720 Td\n" + "\n".join(f"({ln}) Tj\n0 -18 Td" for ln in lines) + "\nET\n"
    comp = zlib.compress(content.encode("latin-1"))
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n",
        f"4 0 obj << /Length {len(comp)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
        + comp
        + b"\nendstream\nendobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for o in objs:
        offsets.append(len(buf))
        buf.extend(o)
    xref = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
    path.write_bytes(bytes(buf))


def test_dlp_gate_and_docx_blocking(fixtures, tmp_path):
    assert scan_text_for_dlp("clean text Authorization: Bearer [SECRET_REDACTED]") == []
    issues = scan_text_for_dlp("Leaked [HOST_1] and {{ raw }} and AKIAABCDEFGHIJKLMNOP")
    assert len(issues) == 3

    rep = Report.model_validate(json.loads((fixtures / "sample_report.json").read_text(encoding="utf-8")))
    rep.findings[0].enriched.description += " Refer to [HOST_1] at {{ leak }}."
    out = tmp_path / "blocked.docx"
    with pytest.raises(ReleaseBlocked, match="Outbound DLP blocked"):
        render_docx(rep, out)
    assert not out.exists()


def test_ungrounded_entity_guard_flags_invented_ip_and_url():
    class HallucinatingLLM:
        def chat(self, tier, system, user):
            return ""

        def structured(self, tier, schema, system, user, retries=2):
            return EnrichedFields(
                description="Connects to 198.51.100.77 and https://invented-host.example/api",
                business_impact="Impact",
                steps_to_reproduce=["Step 1"],
                remediation="Fix it",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            )

    raw = RawFinding(
        source_tool=SourceTool.BURP,
        title="SQL injection",
        assets=[Asset(identifier="https://api.acme.example/v2/search")],
        cwe=["CWE-89"],
    )
    fields, notes = enrich_finding(raw, FindingLibrary.load().match(raw), HallucinatingLLM())
    assert fields.needs_human_review is True
    assert any("198.51.100.77" in n for n in notes)
    assert any("invented-host.example" in n for n in notes)


def test_json_schema_fallback_and_cache(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tmp_path / "tel.jsonl"))
    get_settings.cache_clear()
    try:
        calls: list[dict] = []

        class FakeCompletions:
            def create(self, **kwargs):
                calls.append(kwargs)
                if "response_format" in kwargs:
                    raise RuntimeError("400 response_format json_schema unsupported")
                payload = json.dumps(
                    {
                        "description": "d",
                        "business_impact": "b",
                        "steps_to_reproduce": ["s1"],
                        "remediation": "r",
                        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                    }
                )
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content=payload))],
                    usage=SimpleNamespace(prompt_tokens=10, completion_tokens=20, total_tokens=30),
                )

        client = LiteLLMClient(telemetry=True)
        client._client = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))
        res1 = client.structured("fast", EnrichedFields, "sys", "user")
        res2 = client.structured("fast", EnrichedFields, "sys", "user")
        assert res1.description == "d" and res2.description == "d"
        # Call 1 tried response_format -> failed -> fallback succeeded (2 calls); res2 hit cache (0 extra calls)
        assert len(calls) == 2
    finally:
        get_settings.cache_clear()


def test_pdf_contract_review_and_kb_indexer(tmp_path):
    pdf = tmp_path / "agreement.pdf"
    _make_minimal_pdf(
        pdf,
        [
            "Payment is due within 60 days of invoice.",
            "Supplier will notify Customer within 72 hours of a security breach.",
        ],
    )
    extracted = extract_text_from_pdf(pdf)
    assert "60 days" in extracted and "72 hours" in extracted
    rep = review_contract_file(pdf)
    assert {d.clause.clause_type for d in rep.deviations} == {
        "payment_terms",
        "breach_notification",
        "limitation_of_liability",
    }

    assert len(chunk_text("A" * 1500, max_chars=700, overlap=100)) >= 3

    class FakeStore:
        def __init__(self):
            self.upserted = []

        def ensure_collection(self):
            pass

        def upsert(self, ctx, chunks):
            self.upserted.append((ctx.client_id, chunks))
            return len(chunks)

    (tmp_path / "notes.md").write_text("# Stack\nUse parameterized SQL queries in FastAPI.", encoding="utf-8")
    store = FakeStore()
    n = index_path(store, TenantContext(client_id="acme"), "vapt", tmp_path / "notes.md")
    assert n == 1 and store.upserted[0][0] == "acme"


def test_async_run_incident_branded_chart_and_portal(monkeypatch, fixtures, tmp_path):
    tokens = {"tok-cons": {"client_id": "acme", "role": "consultant", "actor": "Tester A"}}
    monkeypatch.setenv("AAI_DEV_TOKENS", json.dumps(tokens))
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        client = TestClient(app)

        # Portal HTML check (offline, zero CDNs)
        portal = client.get("/portal")
        assert portal.status_code == 200
        assert "https://" not in portal.text and "http://" not in portal.text
        assert "7. vCISO Risk Management &amp; CERT-In 6h Triage" in portal.text

        # Async run endpoint
        eng_text = (fixtures / "engagement.json").read_text(encoding="utf-8")
        xml_bytes = (fixtures / "burp_sample.xml").read_bytes()
        r = client.post(
            "/vapt/runs/async?stub=true",
            headers={"Authorization": "Bearer tok-cons"},
            files={"file": ("burp_sample.xml", xml_bytes, "application/xml")},
            data={"engagement_json": eng_text},
        )
        assert r.status_code == 202
        job_id = r.json()["job_id"]
        jr = client.get(f"/vapt/jobs/{job_id}", headers={"Authorization": "Bearer tok-cons"})
        assert jr.status_code == 200 and jr.json()["status"] == "completed"

        # CERT-In 6h incident API & docx
        inc_resp = client.post(
            "/incident/draft",
            headers={"Authorization": "Bearer tok-cons"},
            json={
                "incident_id": "INC-99",
                "client_name": "Acme Payments",
                "detected_at": "2026-09-05T10:00:00Z",
                "summary": "Ransomware encryption detected from 203.0.113.5",
                "affected_systems": ["app-01"],
                "log_excerpt": "Authorization: Bearer secret999999",
            },
        )
        assert inc_resp.status_code == 200
        data = inc_resp.json()
        assert "Ransomware" in data["cert_in_category"]
        assert data["reporting_deadline"].startswith("2026-09-05T16:00:00")
        assert "secret999999" not in json.dumps(data)

        draft = draft_cert_in_incident(
            IncidentInput(
                incident_id="INC-99",
                client_name="Acme",
                detected_at=datetime(2026, 9, 5, 10, 0, tzinfo=UTC),
                summary="Ransomware",
            )
        )
        inc_docx = render_incident_docx(draft, tmp_path / "inc.docx")
        assert inc_docx.exists()

        # Branded logo + Pillow chart embedded in VAPT docx + DLP pass
        rep = Report.model_validate(json.loads((fixtures / "sample_report.json").read_text(encoding="utf-8")))
        chart_p = render_severity_chart(rep, tmp_path / "chart.png")
        assert chart_p.read_bytes()[:4] == b"\x89PNG"
        logo_p = tmp_path / "logo.png"
        Image.new("RGB", (120, 40), (31, 58, 95)).save(logo_p)
        docx_out = render_docx(rep, tmp_path / "branded.docx", include_chart=True, brand_logo=logo_p)
        assert verify_docx_dlp(docx_out) == []
        with zipfile.ZipFile(docx_out) as zf:
            media = [n for n in zf.namelist() if n.startswith("word/media/")]
            assert len(media) >= 2
    finally:
        get_settings.cache_clear()
