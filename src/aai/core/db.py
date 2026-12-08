"""
Postgres access with tenant scoping. ALWAYS use tenant_conn(); it sets app.client_id
so row-level security filters every query. Without it, RLS returns zero rows (fails closed).
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext


def atomic_write_text(path: Path, content: str) -> None:
    """Crash-safe atomic file write across Windows and macOS."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(content, encoding="utf-8")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def get_postgres_saver():
    """Return a configured LangGraph PostgresSaver context manager (requires `persist` extra & live Postgres)."""
    from langgraph.checkpoint.postgres import PostgresSaver

    return PostgresSaver.from_conn_string(get_settings().admin_database_url)


@contextmanager
def tenant_conn(ctx: TenantContext) -> Iterator[psycopg.Connection]:
    ctx.require()
    with psycopg.connect(get_settings().database_url) as conn:
        with conn.transaction():
            conn.execute("SELECT set_config('app.client_id', %s, true)", (ctx.client_id,))
            yield conn


@contextmanager
def admin_conn() -> Iterator[psycopg.Connection]:
    """Migrations / onboarding only. Never call from request handlers."""
    with psycopg.connect(get_settings().admin_database_url) as conn:
        yield conn
