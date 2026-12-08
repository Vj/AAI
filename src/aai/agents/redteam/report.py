"""Red Team reporting engine (Phase 4): MITRE ATT&CK timeline, MTTD metrics, Mermaid kill-chain, DOCX/MD."""

from __future__ import annotations

import json
from pathlib import Path

from docx import Document

from aai.core.llm import LLM
from aai.core.redaction import Redactor, scrub_secrets
from aai.schemas.redteam import ActionOutcome, DetectionMetrics, RedTeamInput, RedTeamReport


def _sanitize_mermaid_label(text: str) -> str:
    return text.replace('"', "'").replace("\n", " ").strip()


def _build_mermaid(steps) -> str:
    nodes: dict[str, str] = {}

    def _nid(name: str) -> str:
        if name not in nodes:
            nodes[name] = f"N{len(nodes)}"
        return nodes[name]

    lines = ["flowchart LR"]
    edges: list[str] = []
    for st in steps:
        src_id = _nid(st.source_node)
        dst_id = _nid(st.target_node)
        lbl = _sanitize_mermaid_label(f"{st.technique_id} ({st.outcome.value})")
        edges.append(
            f'  {src_id}["{_sanitize_mermaid_label(st.source_node)}"] -->|"{lbl}"| {dst_id}["{_sanitize_mermaid_label(st.target_node)}"]'
        )
    lines.extend(edges)
    return "\n".join(lines)


def build_redteam_report(data: RedTeamInput, llm: LLM | None = None) -> RedTeamReport:
    timeline = sorted(data.steps, key=lambda s: s.timestamp)
    total = len(timeline)
    successful = sum(1 for s in timeline if s.outcome == ActionOutcome.SUCCESS)
    detected = sum(1 for s in timeline if s.blue_team_detected or s.outcome == ActionOutcome.DETECTED)
    latencies = [s.detection_latency_minutes for s in timeline if s.detection_latency_minutes is not None]
    mttd = round(sum(latencies) / len(latencies), 2) if latencies else None
    det_rate = round((detected / total) * 100.0, 1) if total else 0.0

    tactics: dict[str, int] = {}
    gaps: list[str] = []
    cleaned_timeline = []
    for st in timeline:
        tactics[st.tactic] = tactics.get(st.tactic, 0) + 1
        if st.outcome == ActionOutcome.SUCCESS and not st.blue_team_detected:
            gaps.append(
                f"{st.step_id} [{st.technique_id} - {st.technique_name}] on {st.target_node}: "
                f"succeeded undetected"
                + (f" (bypassed: {st.control_bypassed})" if st.control_bypassed else "")
            )
        cleaned_timeline.append(
            st.model_copy(update={"evidence": scrub_secrets(st.evidence) if st.evidence else None})
        )

    metrics = DetectionMetrics(
        total_steps=total,
        successful_steps=successful,
        detected_steps=detected,
        detection_rate_pct=det_rate,
        mean_time_to_detect_minutes=mttd,
    )

    if llm is not None:
        red = Redactor()
        prompt = (
            f"Objective: {red.redact(data.objective)}\n"
            f"Metrics: total={total}, successful={successful}, detected={detected} ({det_rate}%), MTTD={mttd} min\n"
            f"Detection gaps:\n" + "\n".join(f"- {red.redact(g)}" for g in gaps[:10])
        )
        narrative = red.restore(
            llm.chat(
                "reason",
                "Write a concise 3-sentence executive summary of this Red Team exercise using ONLY the supplied facts.",
                prompt,
            )
        )
    else:
        mttd_txt = f" with mean detection time {mttd} min" if mttd is not None else ""
        narrative = (
            f"The Red Team executed {total} adversarial steps toward '{data.objective}', with {successful} "
            f"succeeding. Blue Team telemetry detected {detected} of {total} steps ({det_rate}%){mttd_txt}, "
            f"leaving {len(gaps)} undetected detection gap(s) requiring rule tuning."
        )

    return RedTeamReport(
        engagement_id=data.engagement_id,
        client_name=data.client_name,
        objective=data.objective,
        metrics=metrics,
        tactic_breakdown=tactics,
        attack_graph_mermaid=_build_mermaid(cleaned_timeline),
        detection_gaps=gaps,
        executive_narrative=narrative,
        timeline=cleaned_timeline,
    )


def load_redteam_file(path: str | Path) -> RedTeamInput:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() in (".yaml", ".yml"):
        import yaml

        return RedTeamInput.model_validate(yaml.safe_load(text))
    return RedTeamInput.model_validate(json.loads(text))


def render_redteam_markdown(report: RedTeamReport, out_path: str | Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"# Red Team Report: {report.client_name} ({report.engagement_id})",
        "",
        f"**Objective:** {report.objective}",
        "",
        "## Executive Summary",
        report.executive_narrative,
        "",
        "## Detection Metrics",
        f"- Total Steps: {report.metrics.total_steps}",
        f"- Successful Steps: {report.metrics.successful_steps}",
        f"- Detected Steps: {report.metrics.detected_steps} ({report.metrics.detection_rate_pct}%)",
        f"- Mean Time to Detect (MTTD): {report.metrics.mean_time_to_detect_minutes or 'N/A'} min",
        "",
        "## Attack Path",
        "```mermaid",
        report.attack_graph_mermaid,
        "```",
        "",
        "## Detection Gaps",
        *([f"- {g}" for g in report.detection_gaps] or ["- None observed"]),
        "",
        "## Chronological Timeline",
        "| Step | Timestamp | Tactic | Technique | Source -> Target | Outcome | Detected |",
        "|---|---|---|---|---|---|---|",
        *[
            f"| {s.step_id} | {s.timestamp.isoformat()} | {s.tactic} | {s.technique_id} ({s.technique_name}) | "
            f"{s.source_node} -> {s.target_node} | {s.outcome.value} | {'Yes' if s.blue_team_detected else 'No'} |"
            for s in report.timeline
        ],
    ]
    p.write_text("\n".join(lines), encoding="utf-8")
    return p


def render_redteam_docx(report: RedTeamReport, out_path: str | Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = Document()
    doc.add_heading(f"Red Team Report: {report.client_name}", level=0)
    doc.add_paragraph(f"Engagement ID: {report.engagement_id} | Objective: {report.objective}")
    doc.add_heading("Executive Summary", level=1)
    doc.add_paragraph(report.executive_narrative)
    doc.add_heading("Detection Metrics", level=1)
    doc.add_paragraph(
        f"Steps: {report.metrics.total_steps} | Successful: {report.metrics.successful_steps} | "
        f"Detected: {report.metrics.detected_steps} ({report.metrics.detection_rate_pct}%) | "
        f"MTTD: {report.metrics.mean_time_to_detect_minutes or 'N/A'} min"
    )
    doc.add_heading("Detection Gaps", level=1)
    for g in report.detection_gaps or ["None observed"]:
        doc.add_paragraph(g, style="List Bullet")
    doc.add_heading("Attack Timeline", level=1)
    tbl = doc.add_table(rows=1, cols=6)
    for idx, hdr in enumerate(("Step", "Tactic", "Technique", "Path", "Outcome", "Detected")):
        tbl.rows[0].cells[idx].text = hdr
    for s in report.timeline:
        row = tbl.add_row().cells
        row[0].text = s.step_id
        row[1].text = s.tactic
        row[2].text = f"{s.technique_id} {s.technique_name}"
        row[3].text = f"{s.source_node} -> {s.target_node}"
        row[4].text = s.outcome.value
        row[5].text = "Yes" if s.blue_team_detected else "No"
    doc.save(str(p))
    return p
