"""vCISO scheduled digest & cross-engagement risk register workflows (Phase 4)."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from aai.schemas.vapt import SEVERITY_ORDER, FindingStatus, Report, Severity
from aai.schemas.vciso import RiskRegisterItem, SLAPolicy, VCISODigest


def load_reports_from_dir(directory: str | Path) -> list[Report]:
    d = Path(directory)
    reports: list[Report] = []
    for p in sorted(d.rglob("*.json")):
        try:
            reports.append(Report.model_validate_json(p.read_text(encoding="utf-8")))
        except Exception:
            continue
    return reports


def build_vciso_digest(
    reports: list[Report],
    client_id: str,
    as_of: date | None = None,
    sla: SLAPolicy | None = None,
) -> VCISODigest:
    today = as_of or date.today()
    policy = sla or SLAPolicy()
    open_statuses = {FindingStatus.OPEN, FindingStatus.PARTIAL, FindingStatus.NOT_RETESTED}

    register: list[RiskRegisterItem] = []
    cwe_counts: dict[str, int] = {}
    open_cnt = 0
    fixed_cnt = 0

    for rep in reports:
        rep_date = rep.engagement.report_date
        age = max(0, (today - rep_date).days)
        for f in rep.findings:
            for c in f.raw.cwe or []:
                cwe_counts[c.upper()] = cwe_counts.get(c.upper(), 0) + 1

            if f.status == FindingStatus.FIXED:
                fixed_cnt += 1
                continue
            if f.status not in open_statuses:
                continue

            open_cnt += 1
            sla_days = policy.sla_for(f.severity)
            breached = age > sla_days
            kev = any(i.in_kev for i in f.intel)
            register.append(
                RiskRegisterItem(
                    risk_id=f"{rep.engagement.id}:{f.id}",
                    finding_id=f.id,
                    engagement_id=rep.engagement.id,
                    title=f.title,
                    severity=f.severity,
                    cvss_score=f.cvss.score,
                    status=f.status.value,
                    first_seen=rep_date,
                    age_days=age,
                    sla_days=sla_days,
                    sla_breached=breached,
                    kev_listed=kev,
                    cwe=list(f.raw.cwe or []),
                    assets_count=len(f.affected_assets),
                )
            )

    register.sort(
        key=lambda r: (
            not r.kev_listed,
            not r.sla_breached,
            SEVERITY_ORDER.get(Severity(r.severity), 99),
            -r.cvss_score,
            r.risk_id,
        )
    )
    total_tracked = open_cnt + fixed_cnt
    fix_rate = round((fixed_cnt / total_tracked) * 100.0, 1) if total_tracked else 0.0
    sla_breached_cnt = sum(1 for r in register if r.sla_breached)
    kev_open_cnt = sum(1 for r in register if r.kev_listed)
    top_cwes = dict(sorted(cwe_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10])

    board_summary = (
        f"Across {len(reports)} engagement(s) for {client_id} as of {today.isoformat()}: "
        f"{open_cnt} open risk(s) ({sla_breached_cnt} SLA-breached, {kev_open_cnt} CISA KEV), "
        f"{fixed_cnt} remediated ({fix_rate}% fix rate)."
    )
    return VCISODigest(
        client_id=client_id,
        generated_on=today,
        engagements_analyzed=len(reports),
        total_open=open_cnt,
        total_fixed=fixed_cnt,
        fix_rate_pct=fix_rate,
        sla_breached_count=sla_breached_cnt,
        kev_open_count=kev_open_cnt,
        top_cwes=top_cwes,
        risk_register=register,
        board_summary=board_summary,
    )


def render_vciso_markdown(digest: VCISODigest, out_path: str | Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# vCISO Security Posture Digest: {digest.client_id}",
        "",
        f"**Date:** {digest.generated_on.isoformat()}",
        "",
        digest.board_summary,
        "",
        "## Top Recurring CWEs",
        *([f"- {k}: {v}" for k, v in digest.top_cwes.items()] or ["- None"]),
        "",
        "## Prioritised Risk Register",
        "| Risk ID | Severity | CVSS | Age (d) | SLA (d) | Breached | KEV | Title |",
        "|---|---|---:|---:|---:|---|---|---|",
        *[
            f"| {r.risk_id} | {r.severity} | {r.cvss_score} | {r.age_days} | {r.sla_days} | "
            f"{'YES' if r.sla_breached else 'No'} | {'YES' if r.kev_listed else 'No'} | {r.title} |"
            for r in digest.risk_register
        ],
    ]
    p.write_text("\n".join(lines), encoding="utf-8")
    return p
