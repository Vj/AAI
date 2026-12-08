"""
Append-only, hash-chained audit trail. Each row's hash covers the previous hash,
so any edit or deletion in the middle is detectable with verify().
Default sink is a JSONL file (works offline); PostgresSink writes to audit_log under RLS.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext


def _hash(prev: str, body: dict) -> str:
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, default=str)).encode("utf-8")).hexdigest()


class AuditSink(Protocol):
    def write(self, record: dict) -> None: ...
    def last_hash(self) -> str: ...


class JsonlSink:
    def __init__(self, path: Path | None = None):
        self.path = path or get_settings().audit_jsonl
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def last_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return "GENESIS"
        with self.path.open("rb") as f:
            last = f.readlines()[-1]
        return json.loads(last.decode("utf-8"))["row_hash"]

    def write(self, record: dict) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")

    def read_events(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [
            json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()
        ]


class PostgresSink:
    """Writes to audit_log via tenant connection with an advisory lock to prevent hash-chain forks."""

    def __init__(self, ctx: TenantContext):
        self.ctx = ctx

    def last_hash(self) -> str:
        from aai.core.db import tenant_conn

        with tenant_conn(self.ctx) as c:
            row = c.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else "GENESIS"

    def write(self, record: dict) -> None:
        from aai.core.db import tenant_conn

        with tenant_conn(self.ctx) as c:
            c.execute(
                "INSERT INTO audit_log (ts, client_id, actor, action, resource, detail, prev_hash, row_hash)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    datetime.fromisoformat(record["ts"]),
                    record["client_id"],
                    record["actor"],
                    record["action"],
                    record.get("resource"),
                    json.dumps(record["detail"], default=str),
                    record["prev_hash"],
                    record["row_hash"],
                ),
            )

    def append_body(self, body: dict) -> dict:
        """Atomically read prev_hash, compute row_hash, and insert inside a single locked transaction."""
        from aai.core.db import tenant_conn

        with tenant_conn(self.ctx) as c:
            c.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (self.ctx.client_id,))
            row = c.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else "GENESIS"
            rec = {**body, "prev_hash": prev, "row_hash": _hash(prev, body)}
            c.execute(
                "INSERT INTO audit_log (ts, client_id, actor, action, resource, detail, prev_hash, row_hash)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                (
                    datetime.fromisoformat(rec["ts"]),
                    rec["client_id"],
                    rec["actor"],
                    rec["action"],
                    rec.get("resource"),
                    json.dumps(rec["detail"], default=str),
                    rec["prev_hash"],
                    rec["row_hash"],
                ),
            )
            return rec

    def read_events(self) -> list[dict]:
        from aai.core.db import tenant_conn

        with tenant_conn(self.ctx) as c:
            rows = c.execute(
                "SELECT ts, client_id, actor, action, resource, detail, prev_hash, row_hash"
                " FROM audit_log ORDER BY id ASC"
            ).fetchall()
        events = []
        for ts, client_id, actor, action, resource, detail, prev_hash, row_hash in rows:
            ts_str = ts.astimezone(UTC).isoformat() if hasattr(ts, "astimezone") else str(ts)
            det = json.loads(detail) if isinstance(detail, str) else detail
            events.append(
                {
                    "ts": ts_str,
                    "client_id": client_id,
                    "actor": actor,
                    "action": action,
                    "resource": resource or "",
                    "detail": det,
                    "prev_hash": prev_hash,
                    "row_hash": row_hash,
                }
            )
        return events


def get_audit_sink(ctx: TenantContext) -> AuditSink:
    backend = get_settings().audit_backend
    if backend == "postgres":
        return PostgresSink(ctx)
    return JsonlSink()


def log_event(
    ctx: TenantContext,
    action: str,
    resource: str = "",
    detail: dict | None = None,
    sink: AuditSink | None = None,
) -> dict:
    s = get_settings()
    body = {
        "ts": datetime.now(UTC).isoformat(),
        "client_id": ctx.client_id,
        "actor": ctx.actor,
        "action": action,
        "resource": resource,
        "detail": detail or {},
    }
    if sink is None and s.audit_backend == "both":
        jsonl_rec = log_event(ctx, action, resource=resource, detail=detail, sink=JsonlSink())
        PostgresSink(ctx).append_body({k: jsonl_rec[k] for k in body})
        return jsonl_rec

    target = sink or get_audit_sink(ctx)
    if isinstance(target, PostgresSink):
        return target.append_body(body)
    prev = target.last_hash()
    rec = {**body, "prev_hash": prev, "row_hash": _hash(prev, body)}
    target.write(rec)
    return rec


def verify_events(events: list[dict]) -> bool:
    prev = "GENESIS"
    for rec in events:
        body = {k: rec[k] for k in ("ts", "client_id", "actor", "action", "resource", "detail")}
        if rec["prev_hash"] != prev or rec["row_hash"] != _hash(prev, body):
            return False
        prev = rec["row_hash"]
    return True


def verify_jsonl(path: Path) -> bool:
    if not path.exists():
        return True
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return verify_events(events)


def verify_postgres(ctx: TenantContext) -> bool:
    return verify_events(PostgresSink(ctx).read_events())


def export_audit_bundle(
    ctx: TenantContext, out_path: Path, jsonl_path: Path | None = None, use_postgres: bool = False
) -> dict:
    """Export tamper-checked audit trail + local configuration provenance for client/regulator audits."""
    s = get_settings()
    if use_postgres:
        events = PostgresSink(ctx).read_events()
        source = "postgres"
    else:
        sink = JsonlSink(jsonl_path)
        events = [e for e in sink.read_events() if e.get("client_id") == ctx.client_id]
        source = str(sink.path)
    chain_ok = verify_events(events) if use_postgres else verify_jsonl(jsonl_path or s.audit_jsonl)
    bundle = {
        "client_id": ctx.client_id,
        "exported_at": datetime.now(UTC).isoformat(),
        "source": source,
        "chain_intact": chain_ok,
        "offline_mode": s.offline,
        "event_count": len(events),
        "events": events,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2, default=str), encoding="utf-8")
    return bundle
