"""Offline-safe / self-hosted LAN ticket & vulnerability sync connector (DefectDojo, Jira)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.db import atomic_write_text
from aai.core.llm import ensure_local_llm_endpoint
from aai.core.tenancy import TenantContext
from aai.schemas.vapt import Report

_JIRA_PRIORITY = {
    "Critical": "Highest",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Informational": "Lowest",
}


def build_ticket_payloads(
    report: Report,
    target: Literal["defectdojo", "jira"] = "defectdojo",
    *,
    project_key: str = "SEC",
    approved_only: bool = True,
) -> dict[str, Any]:
    """Generate structured DefectDojo or Jira payloads exclusively from vetted findings."""
    findings = [f for f in report.findings if (not approved_only or f.reviewer_approved)]
    if target == "defectdojo":
        items = [
            {
                "title": f.title,
                "severity": "Info" if f.cvss.severity == "Informational" else f.cvss.severity,
                "cvssv3": f.enriched.cvss_vector,
                "cvssv3_score": f.cvss.score,
                "description": f.enriched.description,
                "impact": f.enriched.business_impact,
                "mitigation": f.enriched.remediation,
                "cwe": f.raw.cwe[0] if f.raw.cwe else None,
                "endpoints": [a.identifier for a in f.raw.assets],
                "unique_id_from_tool": f"{report.engagement.id}:{f.id}",
                "verified": f.reviewer_approved,
            }
            for f in findings
        ]
        return {
            "target": "defectdojo",
            "engagement": {
                "name": f"{report.client.name} - {report.engagement.id}",
                "engagement_id": report.engagement.id,
            },
            "exported_count": len(items),
            "skipped_unapproved": len(report.findings) - len(items),
            "findings": items,
        }

    issues = [
        {
            "fields": {
                "project": {"key": project_key},
                "summary": f"[{f.cvss.severity}] {f.title} ({f.id})",
                "issuetype": {"name": "Bug"},
                "priority": {"name": _JIRA_PRIORITY.get(f.cvss.severity, "Medium")},
                "labels": ["staarken-aai", report.engagement.id, f.cvss.severity.lower()],
                "description": (
                    f"Engagement: {report.engagement.id}\n"
                    f"CVSS: {f.cvss.score} ({f.enriched.cvss_vector})\n\n"
                    f"{f.enriched.description}\n\n"
                    f"Remediation:\n{f.enriched.remediation}"
                ),
            }
        }
        for f in findings
    ]
    return {
        "target": "jira",
        "project_key": project_key,
        "exported_count": len(issues),
        "skipped_unapproved": len(report.findings) - len(issues),
        "issues": issues,
    }


def write_ticket_outbox(
    ctx: TenantContext,
    report: Report,
    target: Literal["defectdojo", "jira"] = "defectdojo",
    *,
    project_key: str = "SEC",
    approved_only: bool = True,
    out_path: Path | None = None,
) -> dict[str, Any]:
    """Write normalized DefectDojo/Jira outbox payload locally for air-gapped handoff."""
    ctx.require()
    payload = build_ticket_payloads(
        report, target=target, project_key=project_key, approved_only=approved_only
    )
    dst = out_path or (
        get_settings().data_dir
        / "outputs"
        / ctx.client_id
        / "integrations"
        / f"{report.engagement.id}_{target}.json"
    )
    atomic_write_text(dst, json.dumps(payload, indent=2))
    log_event(
        ctx,
        "integration.ticket_export",
        resource=str(dst.name),
        detail={"target": target, "exported_count": payload["exported_count"]},
    )
    return {"outbox_file": str(dst), **payload}


def push_tickets_local(
    ctx: TenantContext,
    payload: dict[str, Any],
    target_url: str,
    api_token: str = "",
) -> dict[str, Any]:
    """Push ticket export to an internal self-hosted LAN DefectDojo/Jira URL (cloud URLs blocked offline)."""
    import httpx

    ctx.require()
    s = get_settings()
    if s.offline:
        ensure_local_llm_endpoint(target_url, allow_lan=s.allow_lan_llm)

    headers = {"Content-Type": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    resp = httpx.post(target_url, json=payload, headers=headers, timeout=15.0)
    resp.raise_for_status()
    log_event(ctx, "integration.ticket_push", resource=target_url, detail={"status_code": resp.status_code})
    return {"status_code": resp.status_code, "target_url": target_url}
