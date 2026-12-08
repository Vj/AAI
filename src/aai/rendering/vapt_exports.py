"""Additional deterministic VAPT report exports (CSV finding register with formula neutralization, JSON)."""

from __future__ import annotations

import csv
from pathlib import Path

from aai.schemas.vapt import Report


def _safe_csv_cell(value: str | float | int | None) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_findings_csv(report: Report, out_path: str | Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    headers = [
        "ID",
        "Title",
        "Severity",
        "CVSS Score",
        "CVSS Vector",
        "Status",
        "CWE",
        "CVE",
        "KEV",
        "Max EPSS",
        "OWASP",
        "Affected Assets",
        "Reviewer Approved",
        "Retest Notes",
    ]
    with p.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for item in report.findings:
            kev = "Yes" if any(i.in_kev for i in item.intel) else "No"
            epss_vals = [i.epss for i in item.intel if i.epss is not None]
            max_epss = f"{max(epss_vals):.4f}" if epss_vals else ""
            assets = "; ".join(
                f"{a.identifier} ({a.detail})" if a.detail else a.identifier for a in item.affected_assets
            )
            writer.writerow(
                [
                    _safe_csv_cell(item.id),
                    _safe_csv_cell(item.title),
                    _safe_csv_cell(item.severity),
                    _safe_csv_cell(item.cvss.score),
                    _safe_csv_cell(item.cvss.vector),
                    _safe_csv_cell(item.status.value),
                    _safe_csv_cell(item.cwe_str),
                    _safe_csv_cell(item.cve_str),
                    _safe_csv_cell(kev),
                    _safe_csv_cell(max_epss),
                    _safe_csv_cell(item.owasp),
                    _safe_csv_cell(assets),
                    _safe_csv_cell(item.reviewer_approved),
                    _safe_csv_cell(item.retest_notes or ""),
                ]
            )
    return p


def export_report_json(report: Report, out_path: str | Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return p
