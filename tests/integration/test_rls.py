"""Needs `make up` (Postgres running). Proves row-level security isolates tenants at the DB layer."""

import os

import pytest

pytestmark = pytest.mark.integration
psycopg = pytest.importorskip("psycopg")


@pytest.fixture(scope="module")
def admin():
    url = os.environ.get("AAI_ADMIN_DATABASE_URL")
    if not url:
        pytest.skip("AAI_ADMIN_DATABASE_URL not set")
    try:
        conn = psycopg.connect(url, autocommit=True)
    except Exception as e:
        pytest.skip(f"Postgres not reachable: {e}")
    yield conn
    conn.execute("DELETE FROM orchestrator_plans WHERE plan_id LIKE 'RLS-%'")
    conn.execute("DELETE FROM findings WHERE engagement_id LIKE 'RLS-%'")
    conn.execute("DELETE FROM engagements WHERE engagement_id LIKE 'RLS-%'")
    conn.execute("DELETE FROM clients WHERE client_id LIKE 'rls-%'")
    conn.close()


def test_tenant_cannot_see_other_tenant(admin):
    from aai.core.db import tenant_conn
    from aai.core.tenancy import TenantContext

    for cid in ("rls-a", "rls-b"):
        admin.execute("INSERT INTO clients VALUES (%s,%s) ON CONFLICT DO NOTHING", (cid, cid))
    a, b = TenantContext("rls-a"), TenantContext("rls-b")
    with tenant_conn(a) as c:
        c.execute(
            "INSERT INTO engagements (engagement_id, client_id, title, test_type) VALUES ('RLS-1','rls-a','t','web')"
        )
    with tenant_conn(b) as c:
        assert c.execute("SELECT count(*) FROM engagements WHERE engagement_id='RLS-1'").fetchone()[0] == 0
    with tenant_conn(a) as c:
        assert c.execute("SELECT count(*) FROM engagements WHERE engagement_id='RLS-1'").fetchone()[0] == 1


def test_missing_tenant_setting_returns_nothing(admin):
    import psycopg as pg

    from aai.core.config import get_settings

    with pg.connect(get_settings().database_url) as c:
        assert c.execute("SELECT count(*) FROM engagements").fetchone()[0] == 0  # fails closed


def test_orchestrator_plans_rls_isolation(admin):
    from aai.core.db import tenant_conn
    from aai.core.tenancy import TenantContext

    for cid in ("rls-a", "rls-b"):
        admin.execute("INSERT INTO clients VALUES (%s,%s) ON CONFLICT DO NOTHING", (cid, cid))
    a, b = TenantContext("rls-a"), TenantContext("rls-b")
    with tenant_conn(a) as c:
        c.execute(
            "INSERT INTO orchestrator_plans (plan_id, client_id, status, payload)"
            " VALUES ('RLS-PLAN-1', 'rls-a', 'planned', '{\"plan_id\":\"RLS-PLAN-1\"}')"
        )
    with tenant_conn(b) as c:
        assert (
            c.execute("SELECT count(*) FROM orchestrator_plans WHERE plan_id='RLS-PLAN-1'").fetchone()[0] == 0
        )
    with tenant_conn(a) as c:
        assert (
            c.execute("SELECT count(*) FROM orchestrator_plans WHERE plan_id='RLS-PLAN-1'").fetchone()[0] == 1
        )
