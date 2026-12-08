import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel

from aai.api.main import app
from aai.core.benchmark import benchmark_models
from aai.core.config import get_settings
from aai.core.eval_ops import run_all_agent_evals
from aai.core.llm import LiteLLMClient, fit_prompt_to_budget, read_llm_telemetry
from aai.core.tenancy import TenantContext
from aai.retrieval.service import SharedKnowledgeService


class _DemoAnswer(BaseModel):
    answer: str


def test_shared_kb_isolation_org_shared_and_conflicts(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    get_settings.cache_clear()
    try:
        svc = SharedKnowledgeService(kb_dir=tmp_path / "data" / "kb")
        ctx_a = TenantContext(client_id="client_a", actor="userA", role="consultant")
        ctx_b = TenantContext(client_id="client_b", actor="userB", role="consultant")
        ctx_admin = TenantContext(client_id="client_a", actor="admin", role="admin")

        v1 = tmp_path / "breach_policy.txt"
        v1.write_text("Security incident notification window is 6 hours.", encoding="utf-8")
        svc.ingest_local_kb(ctx_a, "compliance", v1, version="1.0", shared_org=False)

        v2 = tmp_path / "breach_policy.txt"
        v2.write_text("Security incident notification window is 48 hours.", encoding="utf-8")
        svc.ingest_local_kb(ctx_a, "compliance", v2, version="2.0", shared_org=False)

        org_doc = tmp_path / "staarken_baseline.md"
        org_doc.write_text(
            "# Baseline\n\nAll critical findings require remediation verification and evidence.",
            encoding="utf-8",
        )
        # Consultant cannot write to org_shared KB
        with pytest.raises(PermissionError):
            svc.ingest_local_kb(ctx_a, "compliance", org_doc, shared_org=True)

        # Admin can publish to org_shared KB
        svc.ingest_local_kb(ctx_admin, "compliance", org_doc, version="1.0", shared_org=True)

        # Client B cannot read Client A private docs even with include_org_shared=True
        res_b_org = svc.search(ctx_b, "compliance", "remediation verification", include_org_shared=True)
        assert res_b_org["hits"]
        assert all(h["scope"] == "org_shared" for h in res_b_org["hits"])
        assert all(h["citation"] for h in res_b_org["hits"])

        res_b_priv = svc.search(ctx_b, "compliance", "48 hours", include_org_shared=False)
        assert res_b_priv["hits"] == []

        # Client A sees both hits and detected version/window conflicts
        res_a = svc.search(ctx_a, "compliance", "notification window", include_org_shared=True)
        assert res_a["hits"]
        conflict_types = {c["type"] for c in res_a["conflicts"]}
        assert {"version_divergence", "policy_window_conflict"}.issubset(conflict_types)
    finally:
        get_settings.cache_clear()


def test_fit_prompt_to_budget_truncates_oversized_input():
    sys_prompt = "You are a reviewer."
    short_user, trunc_short = fit_prompt_to_budget(sys_prompt, "short input", max_chars=2000)
    assert short_user == "short input"
    assert trunc_short is False

    big_user = ("A" * 2000) + ("Z" * 2000)
    trimmed, trunc_big = fit_prompt_to_budget(sys_prompt, big_user, max_chars=1000)
    assert trunc_big is True
    assert "...[truncated for local context budget]..." in trimmed
    assert len(trimmed) < 1000
    assert trimmed.startswith("AAAA") and trimmed.endswith("ZZZZ")


def test_litellm_agent_routing_and_fallback(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tmp_path / "telemetry.jsonl"))
    get_settings.cache_clear()
    try:
        client = LiteLLMClient(telemetry=True)
        calls: list[str] = []

        def fake_create(**kwargs):
            calls.append(kwargs["model"])
            if kwargs["model"] == "fast":
                raise RuntimeError("fast tier model overloaded")
            payload = '{"answer": "fallback ok"}'
            if kwargs["messages"][-1]["content"] == "ping":
                payload = "chat fallback ok"
            return SimpleNamespace(
                choices=[SimpleNamespace(message=SimpleNamespace(content=payload))],
                usage=SimpleNamespace(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            )

        monkeypatch.setattr(client._client.chat.completions, "create", fake_create)

        # grc routes to 'fast' first; on error it must fall back to 'reason'
        text, meta = client.chat_for_agent("grc", "system", "ping")
        assert text == "chat fallback ok"
        assert meta["tier_used"] == "reason"
        assert meta["fallback_used"] is True
        assert meta["attempted_tiers"] == ["fast", "reason"]

        parsed, smeta = client.structured_for_agent("grc", _DemoAnswer, "system", "extract answer")
        assert parsed.answer == "fallback ok"
        assert smeta["fallback_used"] is True
        assert smeta["tier_used"] == "reason"

        recs = read_llm_telemetry(tmp_path / "telemetry.jsonl")
        assert any(r.agent_id == "grc" and r.fallback_used and r.success for r in recs)
    finally:
        get_settings.cache_clear()


def test_multi_agent_eval_and_benchmark(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tmp_path / "telemetry.jsonl"))
    get_settings.cache_clear()
    try:
        report, path = run_all_agent_evals(live=False, out_dir=tmp_path / "eval")
        assert path.exists()
        assert path.with_suffix(".jsonl").exists()
        assert report["passed"] == report["total"]
        for expected in (
            "vapt",
            "grc",
            "threat_intel",
            "contract",
            "redteam",
            "vciso",
            "incident",
            "security",
        ):
            assert expected in report["by_agent"]
            assert report["by_agent"][expected]["passed"] == report["by_agent"][expected]["total"]

        bench = benchmark_models(live=False, out_path=tmp_path / "bench" / "b.json", all_agents=True)
        assert bench["recommended_tier"] in ("fast", "reason")
        assert len(bench["agents"]) >= 8
        assert (tmp_path / "bench" / "b.json").exists()
        assert (tmp_path / "bench" / "b.md").exists()
    finally:
        get_settings.cache_clear()


def test_kb_routes_orchestrator_rag_and_governance_eval(monkeypatch, tmp_path):
    tokens = {
        "tok-cons": {"client_id": "acme", "role": "consultant", "actor": "Consultant"},
        "tok-admin": {"client_id": "acme", "role": "admin", "actor": "Admin"},
        "tok-other": {"client_id": "beta", "role": "reviewer", "actor": "Other"},
    }
    monkeypatch.setenv("AAI_DEV_TOKENS", json.dumps(tokens))
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("AAI_AUDIT_JSONL", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AAI_LLM_TELEMETRY_JSONL", str(tmp_path / "telemetry.jsonl"))
    get_settings.cache_clear()
    try:
        client = TestClient(app)

        # Consultant forbidden from writing org_shared KB
        r_forbid = client.post(
            "/kb/index?domain=vapt&shared_org=true",
            headers={"Authorization": "Bearer tok-cons"},
            files={"file": ("shared.md", b"# Baseline\nSecret org note", "text/markdown")},
        )
        assert r_forbid.status_code == 403

        # Admin publishes org_shared KB entry
        r_org = client.post(
            "/kb/index?domain=vapt&shared_org=true",
            headers={"Authorization": "Bearer tok-admin"},
            files={
                "file": (
                    "org_guidance.md",
                    b"# VAPT Standard\nAlways verify CVE-2024-9999 PoC.",
                    "text/markdown",
                )
            },
        )
        assert r_org.status_code == 200 and r_org.json()["scope"] == "org_shared"

        # Tenant private KB upload
        r_priv = client.post(
            "/kb/index?domain=vapt",
            headers={"Authorization": "Bearer tok-cons"},
            files={
                "file": ("acme_notes.txt", b"Acme internal staging host note acme_secret_host.", "text/plain")
            },
        )
        assert r_priv.status_code == 200 and r_priv.json()["scope"] == "acme"

        # Beta cannot find Acme private doc, but can search read-only org_shared baseline
        s_other_priv = client.get(
            "/kb/search?domain=vapt&q=acme_secret_host&include_org_shared=true",
            headers={"Authorization": "Bearer tok-other"},
        )
        assert s_other_priv.status_code == 200 and s_other_priv.json()["hits"] == []

        s_other_org = client.get(
            "/kb/search?domain=vapt&q=CVE-2024-9999&include_org_shared=true",
            headers={"Authorization": "Bearer tok-other"},
        )
        assert s_other_org.status_code == 200 and len(s_other_org.json()["hits"]) >= 1

        docs = client.get("/kb/documents?domain=vapt", headers={"Authorization": "Bearer tok-cons"})
        assert docs.status_code == 200 and len(docs.json()["documents"]) == 2

        # Orchestrator execute with use_kb=true populates retrieved_citations from KB
        plan_resp = client.post(
            "/orchestrator/plan",
            headers={"Authorization": "Bearer tok-cons"},
            json={"instruction": "Check threat intel for CVE-2024-9999"},
        )
        pid = plan_resp.json()["plan_id"]
        exec_resp = client.post(
            f"/orchestrator/plans/{pid}/execute?use_kb=true",
            headers={"Authorization": "Bearer tok-cons"},
        )
        assert exec_resp.status_code == 200
        assert exec_resp.json()["retrieved_citations"]

        # Multi-agent eval & benchmark endpoints
        ev = client.post("/governance/eval?all_agents=true", headers={"Authorization": "Bearer tok-admin"})
        assert ev.status_code == 200 and ev.json()["passed"] == ev.json()["total"]

        bm = client.post(
            "/governance/benchmark?all_agents=true", headers={"Authorization": "Bearer tok-admin"}
        )
        assert bm.status_code == 200 and bm.json()["agents"]

        portal = client.get("/portal")
        assert portal.status_code == 200
        assert "/kb/search" in portal.text and "/governance/eval" in portal.text
    finally:
        get_settings.cache_clear()
