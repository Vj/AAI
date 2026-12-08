"""Postgres repository helpers for VAPT engagements, findings, human corrections, and rule checksums."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from aai.core.config import get_settings
from aai.core.db import admin_conn, tenant_conn
from aai.core.tenancy import TenantContext
from aai.schemas.vapt import Finding, Report


def compute_governance_checksums() -> dict[str, dict[str, str]]:
    """Compute deterministic SHA-256 checksums for local rules, model tiers, and prompt files."""
    s = get_settings()
    out: dict[str, dict[str, str]] = {"configs": {}, "prompts": {}}
    if s.configs_dir.exists():
        for p in sorted(s.configs_dir.rglob("*.yaml")):
            rel = str(p.relative_to(s.configs_dir)).replace("\\", "/")
            out["configs"][rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    prompts_dir = Path(__file__).parent / "prompts"
    if prompts_dir.exists():
        for p in sorted(prompts_dir.glob("*.md")):
            out["prompts"][p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def ensure_client(client_id: str, name: str) -> None:
    """Register or update a client record (uses admin_conn since aai_app only has SELECT on clients)."""
    with admin_conn() as c:
        c.execute(
            "INSERT INTO clients (client_id, name) VALUES (%s, %s) "
            "ON CONFLICT (client_id) DO UPDATE SET name = EXCLUDED.name",
            (client_id, name),
        )
        c.commit()


def save_engagement(ctx: TenantContext, engagement: dict, scope: list[dict] | None = None) -> None:
    with tenant_conn(ctx) as c:
        c.execute(
            "INSERT INTO engagements (engagement_id, client_id, title, test_type, payload)"
            " VALUES (%s, %s, %s, %s, %s)"
            " ON CONFLICT (engagement_id) DO UPDATE SET"
            " title = EXCLUDED.title, test_type = EXCLUDED.test_type, payload = EXCLUDED.payload",
            (
                engagement["id"],
                ctx.client_id,
                engagement.get("title", "VAPT Engagement"),
                engagement.get("test_type", "VAPT"),
                json.dumps({"engagement": engagement, "scope": scope or []}, default=str),
            ),
        )


def save_finding(ctx: TenantContext, engagement_id: str, finding: Finding) -> None:
    with tenant_conn(ctx) as c:
        c.execute(
            "INSERT INTO findings (finding_id, engagement_id, client_id, status, payload, reviewer_approved, updated_at)"
            " VALUES (%s, %s, %s, %s, %s, %s, now())"
            " ON CONFLICT (engagement_id, finding_id) DO UPDATE SET"
            " status = EXCLUDED.status, payload = EXCLUDED.payload,"
            " reviewer_approved = EXCLUDED.reviewer_approved, updated_at = now()",
            (
                finding.id,
                engagement_id,
                ctx.client_id,
                finding.status.value,
                finding.model_dump_json(),
                finding.reviewer_approved,
            ),
        )


def save_report(ctx: TenantContext, report: Report) -> None:
    save_engagement(
        ctx,
        report.engagement.model_dump(mode="json"),
        [s.model_dump(mode="json") for s in report.scope],
    )
    for finding in report.findings:
        save_finding(ctx, report.engagement.id, finding)


def load_findings(ctx: TenantContext, engagement_id: str) -> list[Finding]:
    with tenant_conn(ctx) as c:
        rows = c.execute(
            "SELECT payload FROM findings WHERE engagement_id = %s ORDER BY finding_id ASC",
            (engagement_id,),
        ).fetchall()
    return [Finding.model_validate(r[0] if isinstance(r[0], dict) else json.loads(r[0])) for r in rows]


def record_correction(
    ctx: TenantContext,
    finding_id: str,
    field: str,
    before: str | None,
    after: str | None,
    edited_by: str | None = None,
) -> None:
    with tenant_conn(ctx) as c:
        c.execute(
            "INSERT INTO corrections (client_id, finding_id, field, before, after, edited_by)"
            " VALUES (%s, %s, %s, %s, %s, %s)",
            (ctx.client_id, finding_id, field, before, after, edited_by or ctx.actor),
        )


def list_corrections(ctx: TenantContext, finding_id: str | None = None) -> list[dict]:
    with tenant_conn(ctx) as c:
        if finding_id:
            rows = c.execute(
                "SELECT id, finding_id, field, before, after, edited_by, created_at"
                " FROM corrections WHERE finding_id = %s ORDER BY id ASC",
                (finding_id,),
            ).fetchall()
        else:
            rows = c.execute(
                "SELECT id, finding_id, field, before, after, edited_by, created_at"
                " FROM corrections ORDER BY id ASC"
            ).fetchall()
    return [
        {
            "id": r[0],
            "finding_id": r[1],
            "field": r[2],
            "before": r[3],
            "after": r[4],
            "edited_by": r[5],
            "created_at": r[6].isoformat() if hasattr(r[6], "isoformat") else str(r[6]),
        }
        for r in rows
    ]
