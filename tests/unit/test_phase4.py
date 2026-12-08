import json
from datetime import UTC, date, datetime

from fastapi.testclient import TestClient

from aai.agents.redteam.report import build_redteam_report, render_redteam_docx, render_redteam_markdown
from aai.agents.vciso.workflows import build_vciso_digest, render_vciso_markdown
from aai.api.main import app
from aai.core.config import get_settings
from aai.schemas.redteam import ActionOutcome, AttackStep, RedTeamInput
from aai.schemas.vapt import Report, ThreatIntel


def test_redteam_report_metrics_mermaid_and_exports(tmp_path):
    inp = RedTeamInput(
        engagement_id="RT-2026-01",
        client_name="Acme Payments",
        objective="Access Core Payment DB",
        crown_jewels=["prod-payments-db"],
        steps=[
            AttackStep(
                step_id="S2",
                timestamp=datetime(2026, 9, 2, 10, 15, tzinfo=UTC),
                tactic="Credential Access",
                technique_id="T1003.001",
                technique_name="LSASS Memory",
                source_node="Workstation-04",
                target_node="DC-01",
                outcome=ActionOutcome.SUCCESS,
                blue_team_detected=True,
                detection_latency_minutes=12.0,
                evidence="Authorization: Bearer topsecret12345678",
            ),
            AttackStep(
                step_id="S1",
                timestamp=datetime(2026, 9, 2, 9, 0, tzinfo=UTC),
                tactic="Initial Access",
                technique_id="T1566.001",
                technique_name="Spearphishing Attachment",
                source_node="External",
                target_node="Workstation-04",
                outcome=ActionOutcome.SUCCESS,
                blue_team_detected=False,
                control_bypassed="Email Gateway",
            ),
        ],
    )

    rep = build_redteam_report(inp)
    assert [s.step_id for s in rep.timeline] == ["S1", "S2"]
    assert rep.metrics.detection_rate_pct == 50.0
    assert rep.metrics.mean_time_to_detect_minutes == 12.0
    assert len(rep.detection_gaps) == 1 and "T1566.001" in rep.detection_gaps[0]
    assert "flowchart LR" in rep.attack_graph_mermaid
    assert "topsecret12345678" not in (rep.timeline[1].evidence or "")

    md = render_redteam_markdown(rep, tmp_path / "rt.md")
    assert "```mermaid" in md.read_text(encoding="utf-8")
    docx_p = render_redteam_docx(rep, tmp_path / "rt.docx")
    assert docx_p.exists() and docx_p.read_bytes()[:2] == b"PK"


def test_vciso_digest_sla_and_api(monkeypatch, fixtures, tmp_path):
    rep = Report.model_validate(json.loads((fixtures / "sample_report.json").read_text(encoding="utf-8")))
    rep.findings[0].intel = [ThreatIntel(cve="CVE-2024-8888", in_kev=True, epss=0.92)]
    digest = build_vciso_digest([rep], client_id="acme", as_of=date(2026, 9, 25))
    assert digest.engagements_analyzed == 1
    assert digest.total_open == 2
    assert (
        digest.sla_breached_count == 1
    )  # VAPT-001 Critical age 36d > 7d SLA; VAPT-002 Medium age 36d <= 90d SLA
    assert digest.kev_open_count == 1
    assert digest.risk_register[0].kev_listed is True
    md = render_vciso_markdown(digest, tmp_path / "digest.md")
    assert "CWE-89" in md.read_text(encoding="utf-8")

    # Verify API routes
    monkeypatch.setenv("AAI_DEV_TOKENS", '{"tok-acme": "acme"}')
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    out_dir = tmp_path / "data" / "outputs" / "acme"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "eng1.json").write_text(rep.model_dump_json(), encoding="utf-8")
    get_settings.cache_clear()
    try:
        client = TestClient(app)
        vc_resp = client.get("/vciso/digest?as_of=2026-09-25", headers={"Authorization": "Bearer tok-acme"})
        assert vc_resp.status_code == 200 and vc_resp.json()["sla_breached_count"] == 1

        rt_resp = client.post(
            "/redteam/report",
            headers={"Authorization": "Bearer tok-acme"},
            json={
                "engagement_id": "RT-1",
                "client_name": "Acme",
                "objective": "Test",
                "steps": [
                    {
                        "step_id": "S1",
                        "timestamp": "2026-09-02T09:00:00Z",
                        "tactic": "Initial Access",
                        "technique_id": "T1566",
                        "technique_name": "Phishing",
                        "source_node": "Ext",
                        "target_node": "Host1",
                    }
                ],
            },
        )
        assert rt_resp.status_code == 200 and rt_resp.json()["metrics"]["total_steps"] == 1
    finally:
        get_settings.cache_clear()
