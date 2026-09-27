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
    return hashlib.sha256((prev + json.dumps(body, sort_keys=True, default=str)).encode()).hexdigest()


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
        return json.loads(last)["row_hash"]

    def write(self, record: dict) -> None:
        with self.path.open("a") as f:
            f.write(json.dumps(record, default=str) + "\n")


class PostgresSink:
    """Writes to audit_log via tenant connection. Use once docker is up."""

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
                "INSERT INTO audit_log (client_id, actor, action, resource, detail, prev_hash, row_hash)"
                " VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (record["client_id"], record["actor"], record["action"], record.get("resource"),
                 json.dumps(record["detail"]), record["prev_hash"], record["row_hash"]),
            )


def log_event(ctx: TenantContext, action: str, resource: str = "", detail: dict | None = None,
              sink: AuditSink | None = None) -> dict:
    sink = sink or JsonlSink()
    prev = sink.last_hash()
    body = {
        "ts": datetime.now(UTC).isoformat(),
        "client_id": ctx.client_id,
        "actor": ctx.actor,
        "action": action,
        "resource": resource,
        "detail": detail or {},
    }
    rec = {**body, "prev_hash": prev, "row_hash": _hash(prev, body)}
    sink.write(rec)
    return rec


def verify_jsonl(path: Path) -> bool:
    prev = "GENESIS"
    for line in path.read_text().splitlines():
        rec = json.loads(line)
        body = {k: rec[k] for k in ("ts", "client_id", "actor", "action", "resource", "detail")}
        if rec["prev_hash"] != prev or rec["row_hash"] != _hash(prev, body):
            return False
        prev = rec["row_hash"]
    return True
