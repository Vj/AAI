"""Executive summary generated from COMPUTED statistics only, so it cannot contradict the report body."""
from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel

from aai.core.llm import LLM
from aai.schemas.vapt import ExecutiveSummary, Report, Severity


class SummaryDraft(BaseModel):
    overview: str
    key_risks: list[str]
    recommendation_themes: list[str]


def overall_rating(report: Report) -> Severity:
    """Deterministic: worst severity present."""
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        if report.counts[sev.value]:
            return sev
    return Severity.INFO


def build_summary(report: Report, llm: LLM) -> ExecutiveSummary:
    facts = [
        f"Client: {report.client.name}",
        f"Test type: {report.engagement.test_type}",
        f"Counts: {report.counts}",
        f"OWASP categories: {report.owasp_breakdown}",
        "Findings (severity | title):",
        *[f"- {f.severity} | {f.title}" for f in report.findings],
    ]
    system = (Path(__file__).parent / "prompts" / "summary_system.md").read_text()
    draft = llm.structured("reason", SummaryDraft, system, "\n".join(facts))
    return ExecutiveSummary(overview=draft.overview, key_risks=draft.key_risks,
                            overall_risk_rating=overall_rating(report),
                            recommendation_themes=draft.recommendation_themes)
