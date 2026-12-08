"""
Postgres access with tenant scoping. ALWAYS use tenant_conn(); it sets app.client_id
so row-level security filters every query. Without it, RLS returns zero rows (fails closed).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import psycopg

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext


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
