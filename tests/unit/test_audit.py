import json

from aai.core.audit import JsonlSink, export_audit_bundle, log_event, verify_jsonl
from aai.core.tenancy import TenantContext


def test_chain_and_tamper_detection(tmp_path):
    sink = JsonlSink(tmp_path / "a.jsonl")
    ctx = TenantContext(client_id="acme", actor="vijay")
    for i in range(3):
        log_event(ctx, "test", detail={"i": i}, sink=sink)
    assert verify_jsonl(sink.path)
    text = sink.path.read_text(encoding="utf-8").replace('"i": 1', '"i": 9')
    sink.path.write_text(text, encoding="utf-8")
    assert not verify_jsonl(sink.path)


def test_export_audit_bundle_filters_tenant(tmp_path):
    sink = JsonlSink(tmp_path / "a.jsonl")
    log_event(TenantContext(client_id="acme", actor="vijay"), "vapt.ingest", detail={"n": 2}, sink=sink)
    log_event(TenantContext(client_id="other", actor="bob"), "vapt.ingest", detail={"n": 1}, sink=sink)
    out = tmp_path / "bundle.json"
    bundle = export_audit_bundle(TenantContext(client_id="acme"), out, jsonl_path=sink.path)
    assert bundle["chain_intact"] is True
    assert bundle["event_count"] == 1
    assert json.loads(out.read_text(encoding="utf-8"))["client_id"] == "acme"
