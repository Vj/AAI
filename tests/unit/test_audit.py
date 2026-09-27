from aai.core.audit import JsonlSink, log_event, verify_jsonl
from aai.core.tenancy import TenantContext


def test_chain_and_tamper_detection(tmp_path):
    sink = JsonlSink(tmp_path / "a.jsonl")
    ctx = TenantContext(client_id="acme", actor="vijay")
    for i in range(3):
        log_event(ctx, "test", detail={"i": i}, sink=sink)
    assert verify_jsonl(sink.path)
    text = sink.path.read_text().replace('"i": 1', '"i": 9')
    sink.path.write_text(text)
    assert not verify_jsonl(sink.path)
