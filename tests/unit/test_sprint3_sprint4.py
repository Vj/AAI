import json
import os
import shutil
import socket
import time
import zipfile
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from fastapi.testclient import TestClient

from aai.api.main import app
from aai.core.config import ROOT, get_settings
from aai.core.db import atomic_write_text
from aai.core.documents import process_document, validate_safe_document
from aai.core.governance import (
    enforce_retention_policy,
    offline_socket_guard,
    rollback_model_tier,
    verify_network_isolation,
)
from aai.core.orchestrator import AgentOrchestrator
from aai.core.tenancy import TenantContext
from aai.integrations.tickets import build_ticket_payloads, push_tickets_local
from aai.schemas.vapt import Report
from scripts.backup_restore import create_backup, verify_backup


def _make_jwt(secret: str, *, client_id: str, role: str, mfa: bool = False, exp_offset: int = 3600) -> str:
    now = int(time.time())
    payload = {
        "sub": "user-123",
        "preferred_username": "reviewer.one",
        "client_id": client_id,
        "role": role,
        "amr": ["pwd", "mfa"] if mfa else ["pwd"],
        "iss": "https://idp.staarken.internal",
        "aud": "staarken-aai",
        "iat": now,
        "exp": now + exp_offset,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def test_oidc_jwt_auth_disables_dev_tokens_and_enforces_mfa(monkeypatch, tmp_path):
    secret = "staarken-offline-test-secret-key-32bytes"
    monkeypatch.setenv("AAI_AUTH_MODE", "oidc")
    monkeypatch.setenv("AAI_JWT_SECRET", secret)
    monkeypatch.setenv("AAI_JWT_ISSUER", "https://idp.staarken.internal")
    monkeypatch.setenv("AAI_JWT_AUDIENCE", "staarken-aai")
    monkeypatch.setenv("AAI_REQUIRE_MFA_FOR_APPROVAL", "true")
    monkeypatch.setenv("AAI_DEV_TOKENS", json.dumps({"legacy-dev": {"client_id": "acme", "role": "admin"}}))
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        client = TestClient(app)

        # Dev token must be rejected in OIDC mode
        assert (
            client.get("/orchestrator/plans", headers={"Authorization": "Bearer legacy-dev"}).status_code
            == 401
        )

        # Wrong secret or expired token rejected
        bad_tok = _make_jwt("wrong-secret-01234567890123456789", client_id="acme", role="reviewer", mfa=True)
        assert (
            client.get("/orchestrator/plans", headers={"Authorization": f"Bearer {bad_tok}"}).status_code
            == 401
        )
        exp_tok = _make_jwt(secret, client_id="acme", role="reviewer", mfa=True, exp_offset=-10)
        assert (
            client.get("/orchestrator/plans", headers={"Authorization": f"Bearer {exp_tok}"}).status_code
            == 401
        )

        # Valid JWT without MFA can create/execute plan, but CANNOT approve when require_mfa_for_approval=true
        no_mfa_tok = _make_jwt(secret, client_id="acme", role="reviewer", mfa=False)
        mfa_tok = _make_jwt(secret, client_id="acme", role="reviewer", mfa=True)

        p = client.post(
            "/orchestrator/plan",
            headers={"Authorization": f"Bearer {no_mfa_tok}"},
            json={"instruction": "Check threat intel CVE-2024-9999"},
        )
        assert p.status_code == 200
        pid = p.json()["plan_id"]
        assert (
            client.post(
                f"/orchestrator/plans/{pid}/execute",
                headers={"Authorization": f"Bearer {no_mfa_tok}"},
            ).status_code
            == 200
        )

        no_mfa_approve = client.post(
            f"/orchestrator/plans/{pid}/approve",
            headers={"Authorization": f"Bearer {no_mfa_tok}"},
            json={"approved": True},
        )
        assert no_mfa_approve.status_code == 403

        ok_approve = client.post(
            f"/orchestrator/plans/{pid}/approve",
            headers={"Authorization": f"Bearer {mfa_tok}"},
            json={"approved": True, "notes": "MFA approved"},
        )
        assert ok_approve.status_code == 200 and ok_approve.json()["status"] == "delivered"
    finally:
        get_settings.cache_clear()


def test_atomic_orchestrator_durability_and_postgres_rls_sql(monkeypatch, tmp_path):
    init_sql = (ROOT / "docker" / "postgres" / "init.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE orchestrator_plans" in init_sql
    assert "ALTER TABLE orchestrator_plans FORCE ROW LEVEL SECURITY" in init_sql
    assert "GRANT SELECT, INSERT, UPDATE ON engagements, findings, orchestrator_plans TO aai_app" in init_sql

    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        target = tmp_path / "atomic.json"
        atomic_write_text(target, '{"ok": true}')
        assert target.read_text(encoding="utf-8") == '{"ok": true}'
        assert [p for p in tmp_path.iterdir() if p.suffix == ".tmp"] == []

        ctx = TenantContext(client_id="acme", actor="tester", role="reviewer")
        plan = AgentOrchestrator().plan(ctx, "Check CVE-2024-9999")
        AgentOrchestrator().execute(ctx, plan.plan_id)

        # Fresh orchestrator reload simulates process/container restart recovery
        reloaded = AgentOrchestrator().load_plan(ctx, plan.plan_id)
        assert reloaded.status == "awaiting_approval"
        assert reloaded.steps[0].status == "completed"
    finally:
        get_settings.cache_clear()


def test_document_zip_traversal_and_size_guards(tmp_path):
    evil_docx = tmp_path / "evil.docx"
    with zipfile.ZipFile(evil_docx, "w") as zf:
        zf.writestr("../escape.txt", b"malicious")
    with pytest.raises(ValueError, match="Unsafe archive entry"):
        process_document(evil_docx)

    small_txt = tmp_path / "oversized.txt"
    small_txt.write_text("X" * 500, encoding="utf-8")
    with pytest.raises(ValueError, match="exceeds max allowed size"):
        validate_safe_document(small_txt, max_bytes=100)


def test_network_isolation_model_rollback_and_retention(monkeypatch, tmp_path):
    iso = verify_network_isolation(probe_external=True)
    assert iso["isolated"] is True
    assert iso["socket_egress_blocked"] is True
    assert iso["docker_loopback_only"] is True
    assert iso["docker_internal_network"] is True

    with offline_socket_guard():
        with pytest.raises(PermissionError, match="Offline socket guard"):
            socket.create_connection(("8.8.8.8", 443), timeout=0.2)

    cfg_dir = tmp_path / "configs"
    cfg_dir.mkdir()
    shutil.copy2(ROOT / "configs" / "models.yaml", cfg_dir / "models.yaml")
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        ctx = TenantContext(client_id="acme", actor="admin", role="admin")
        rb = rollback_model_tier("reason", "qwen2.5:7b", models_yaml_path=cfg_dir / "models.yaml", ctx=ctx)
        assert rb["previous_model"] == "reason"
        assert rb["new_model"] == "qwen2.5:7b"
        assert (cfg_dir / ".snapshots").exists()

        # Retention removes stale uploads/outputs while keeping audit logs untouched
        stale_file = tmp_path / "data" / "uploads" / "acme" / "old_scan.xml"
        stale_file.parent.mkdir(parents=True, exist_ok=True)
        stale_file.write_text("<xml/>", encoding="utf-8")
        old_ts = (datetime.now(UTC) - timedelta(days=400)).timestamp()
        os.utime(stale_file, (old_ts, old_ts))

        res = enforce_retention_policy(ctx, max_age_days=365, dry_run=False)
        assert res["matched_files"] == 1
        assert not stale_file.exists()
        assert (tmp_path / "audit.jsonl").exists()
    finally:
        get_settings.cache_clear()


def test_ticket_export_connectors_and_backup_verify(monkeypatch, tmp_path):
    sample = ROOT / "tests" / "fixtures" / "sample_report.json"
    rep = Report.model_validate_json(sample.read_text(encoding="utf-8"))

    dojo = build_ticket_payloads(rep, target="defectdojo", approved_only=True)
    assert dojo["exported_count"] >= 1
    jira = build_ticket_payloads(rep, target="jira", project_key="SEC", approved_only=True)
    assert jira["exported_count"] >= 1 and jira["issues"][0]["fields"]["project"]["key"] == "SEC"

    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv(
        "AAI_DEV_TOKENS", json.dumps({"tok-rev": {"client_id": "acme", "role": "admin", "actor": "Admin"}})
    )
    get_settings.cache_clear()
    try:
        # Cloud push blocked when AAI_OFFLINE=true
        ctx = TenantContext(client_id="acme", actor="rev", role="reviewer")
        with pytest.raises(RuntimeError, match="Offline egress policy"):
            push_tickets_local(ctx, dojo, "https://jira.example.com/rest/api/2/issue")

        # API route check for /integrations/tickets & /governance/network-isolation
        run_p = tmp_path / "data" / "outputs" / "acme" / "runs" / f"{rep.engagement.id}.json"
        run_p.parent.mkdir(parents=True, exist_ok=True)
        run_p.write_text(json.dumps({"report": rep.model_dump(mode="json")}), encoding="utf-8")
        client = TestClient(app)
        t_resp = client.post(
            "/integrations/tickets",
            headers={"Authorization": "Bearer tok-rev"},
            json={"engagement_id": rep.engagement.id, "target": "defectdojo"},
        )
        assert t_resp.status_code == 200 and t_resp.json()["exported_count"] >= 1
        n_resp = client.get("/governance/network-isolation", headers={"Authorization": "Bearer tok-rev"})
        assert n_resp.status_code == 200 and n_resp.json()["isolated"] is True

        # Encrypted backup verify check
        base = tmp_path / "bkp_src"
        (base / "data").mkdir(parents=True)
        (base / "data" / "note.txt").write_text("evidence", encoding="utf-8")
        bkp = create_backup(tmp_path / "bkp.bin", base_dir=base, password="pw123", include_dirs=("data",))
        ver = verify_backup(bkp, password="pw123")
        assert ver["valid"] is True and ver["encrypted"] is True and ver["file_count"] == 1
        with pytest.raises(ValueError):
            verify_backup(bkp, password="wrong")
    finally:
        get_settings.cache_clear()
