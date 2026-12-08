import hashlib
import json

import pytest
import yaml
from fastapi.testclient import TestClient

from aai.agents.vapt.flywheel import export_to_golden_case, promote_to_library, summarize_corrections
from aai.agents.vapt.workbench import FindingPatch, create_run, patch_finding
from aai.api.main import app
from aai.core.audit import JsonlSink, log_event
from aai.core.config import get_settings
from aai.core.eval_ops import compare_eval_runs, run_golden_suite
from aai.core.governance import (
    build_governance_evidence_pack,
    collect_model_inventory,
    collect_rule_manifest,
    verify_airgap_compliance,
)
from aai.core.llm import (
    LiteLLMClient,
    StubLLM,
    ensure_local_llm_endpoint,
    is_local_endpoint,
    summarize_llm_telemetry,
)
from aai.core.tenancy import TenantContext
from aai.ingestion.router import ingest


def test_offline_egress_guard(monkeypatch):
    assert is_local_endpoint("http://127.0.0.1:4000/v1")[0] is True
    assert is_local_endpoint("http://host.docker.internal:11434")[0] is True
    assert is_local_endpoint("http://192.168.10.20:11434")[0] is True
    assert is_local_endpoint("https://api.openai.com/v1")[0] is False
    assert is_local_endpoint("https://8.8.8.8/v1")[0] is False

    with pytest.raises(RuntimeError, match="Offline egress policy"):
        ensure_local_llm_endpoint("https://api.openai.com/v1")

    monkeypatch.setenv("AAI_OFFLINE", "true")
    monkeypatch.setenv("AAI_LLM_BASE_URL", "https://api.openai.com/v1")
    get_settings.cache_clear()
    try:
        with pytest.raises(RuntimeError, match="Offline egress policy"):
            LiteLLMClient()
    finally:
        get_settings.cache_clear()


def test_privacy_safe_llm_telemetry(monkeypatch, tmp_path):
    tel_path = tmp_path / "telemetry.jsonl"
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tel_path))
    get_settings.cache_clear()
    try:
        llm = StubLLM(telemetry=True)
        llm.chat("fast", "system rules", "TOP_SECRET_CLIENT_PAYLOAD_XYZ")
        raw_text = tel_path.read_text(encoding="utf-8")
        assert "TOP_SECRET_CLIENT_PAYLOAD_XYZ" not in raw_text
        summary = summarize_llm_telemetry(tel_path)
        assert summary["total_calls"] == 1 and summary["success_count"] == 1
    finally:
        get_settings.cache_clear()


def test_airgap_governance_and_evidence_pack(monkeypatch, tmp_path):
    audit_file = tmp_path / "audit.jsonl"
    tel_file = tmp_path / "telemetry.jsonl"
    monkeypatch.setenv("AAI_OFFLINE", "true")
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(audit_file))
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tel_file))
    get_settings.cache_clear()
    try:
        airgap = verify_airgap_compliance()
        assert airgap["compliant"] is True
        assert airgap["litellm_telemetry_disabled"] is True

        inv = collect_model_inventory()
        assert {t["tier"] for t in inv["tiers"]} == {"fast", "reason"}

        rules = collect_rule_manifest()
        assert any(r["rule_set"].endswith("severity.yaml") for r in rules["rules"])
        assert any("cert_in_incident_reporting" in x for x in rules["unverified_legal_rules"])

        ctx = TenantContext(client_id="acme", actor="Reviewer X", role="reviewer")
        log_event(ctx, "vapt.test", detail={"ok": True}, sink=JsonlSink(audit_file))
        out = tmp_path / "pack.json"
        pack = build_governance_evidence_pack(ctx, out_path=out)
        assert pack["organization"] == "Staarken InfoSec LLP"
        assert pack["audit_chain"]["chain_intact"] is True
        body = {k: v for k, v in pack.items() if k != "pack_sha256"}
        assert (
            pack["pack_sha256"]
            == hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        )
    finally:
        get_settings.cache_clear()


def test_eval_suite_and_regression_gate(tmp_path):
    rep, run_path = run_golden_suite(live=False, tag="stub-v1", out_dir=tmp_path)
    assert rep["passed"] == rep["total"] and rep["total"] >= 1
    assert compare_eval_runs(run_path, run_path)["gate_passed"] is True

    regressed = tmp_path / "regressed.json"
    reg_data = json.loads(run_path.read_text(encoding="utf-8"))
    reg_data["results"][0]["pass"] = False
    regressed.write_text(json.dumps(reg_data), encoding="utf-8")
    cmp_res = compare_eval_runs(run_path, regressed)
    assert cmp_res["gate_passed"] is False and len(cmp_res["regressions"]) == 1


def test_flywheel_and_governance_api(monkeypatch, fixtures, tmp_path):
    tokens = {
        "tok-cons": {"client_id": "acme", "role": "consultant", "actor": "Tester A"},
        "tok-rev": {"client_id": "acme", "role": "reviewer", "actor": "Reviewer X"},
    }
    monkeypatch.setenv("AAI_DEV_TOKENS", json.dumps(tokens))
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tmp_path / "telemetry.jsonl"))
    get_settings.cache_clear()
    try:
        ctx = TenantContext(client_id="acme", actor="Reviewer X", role="reviewer")
        context = json.loads((fixtures / "engagement.json").read_text(encoding="utf-8"))
        raw = ingest(fixtures / "burp_sample.xml")
        create_run(ctx, context, raw, stub=True)
        patch_finding(
            ctx,
            context["engagement"]["id"],
            "VAPT-001",
            FindingPatch(
                description="Vetted description for api.acme.example",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                reviewer_approved=True,
            ),
        )

        corr = summarize_corrections(ctx)
        assert corr["total_edits"] == 3 and "description" in corr["by_field"]

        promoted = promote_to_library(
            ctx, context["engagement"]["id"], "VAPT-001", "sqli-promoted", library_dir=tmp_path / "lib"
        )
        promoted_data = yaml.safe_load(promoted.read_text(encoding="utf-8"))
        assert "acme.example" not in promoted_data["description"]

        golden = export_to_golden_case(ctx, context["engagement"]["id"], "VAPT-001", tmp_path / "golden.json")
        assert json.loads(golden.read_text(encoding="utf-8"))["expect"]["severity_in"] == ["Critical"]

        client = TestClient(app)
        assert (
            client.get("/governance/status", headers={"Authorization": "Bearer tok-cons"}).status_code == 403
        )
        st = client.get("/governance/status", headers={"Authorization": "Bearer tok-rev"})
        assert st.status_code == 200 and st.json()["airgap_status"]["compliant"] is True
        assert (
            client.get("/governance/telemetry", headers={"Authorization": "Bearer tok-rev"}).status_code
            == 200
        )
        assert (
            client.get("/governance/evidence-pack", headers={"Authorization": "Bearer tok-rev"}).status_code
            == 200
        )
        assert (
            client.get("/governance/corrections", headers={"Authorization": "Bearer tok-cons"}).json()[
                "total_edits"
            ]
            == 3
        )
        pr = client.post(
            "/governance/promote",
            headers={"Authorization": "Bearer tok-rev"},
            json={"engagement_id": context["engagement"]["id"], "finding_id": "VAPT-001", "slug": "sqli-api"},
        )
        assert pr.status_code == 200
    finally:
        get_settings.cache_clear()
