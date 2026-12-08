"""CERT-In 6-hour incident triage, category classification, 180-day log checklist, and notification drafter."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

from docx import Document

from aai.agents.contracts.rules import BreachRuleSet
from aai.core.llm import LLM
from aai.core.redaction import _IPV4, Redactor, scrub_secrets
from aai.schemas.incident import IncidentDraft, IncidentInput

_CATEGORIES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Malicious code / Ransomware", ("ransomware", "encrypt", "wiper", "trojan", "malware", "beacon")),
    (
        "Data Breach / Data Leak",
        ("exfiltrat", "data breach", "dump", "pii", "leaked database", "unauthorized export"),
    ),
    (
        "Unauthorised Access / Account Compromise",
        (
            "unauthorized",
            "unauthorised",
            "brute force",
            "credential",
            "privilege escalat",
            "ssh login",
            "admin login",
        ),
    ),
    ("Denial of Service (DoS / DDoS)", ("ddos", "dos ", "flood", "syn flood", "rate exhaustion")),
    ("Phishing / Social Engineering", ("phishing", "spearphishing", "credential harvest", "spoofed email")),
    ("Website Defacement / Intrusion", ("defacement", "webshell", "web shell", "rce", "sql injection")),
    (
        "Targeted Scanning / Probing of Critical Systems",
        ("port scan", "reconnaissance", "vulnerability scan", "probing"),
    ),
    (
        "Cloud / Identity Infrastructure Attack",
        ("iam", "s3", "ec2", "assume role", "cloudtrail", "kubernetes", "container"),
    ),
)

_SHA256_RE = re.compile(r"\b[0-9a-f]{64}\b", re.I)

_CHECKLIST = [
    "Enable and verify NTP synchronisation across all firewalls, IDS/IPS, SIEM, endpoints, and cloud logs (CERT-In Direction Point 1).",
    "Preserve raw firewall, proxy, VPN, authentication, and EDR/Sysmon logs securely for at least 180 rolling days within Indian jurisdiction (Point 4).",
    "Isolate compromised hosts/accounts while capturing volatile memory and disk forensic images before wiping.",
    "Submit initial notification to incident@cert-in.org.in within 6 hours of detection and maintain follow-up root-cause evidence.",
]


def classify_cert_in_category(text: str) -> str:
    low = text.lower()
    for cat, kws in _CATEGORIES:
        if any(k in low for k in kws):
            return cat
    return "Other Reportable Cyber Security Incident"


def draft_cert_in_incident(inp: IncidentInput, llm: LLM | None = None) -> IncidentDraft:
    rules = BreachRuleSet.load()
    cert_rule = rules.get("cert_in_incident_reporting")
    deadline_hours = float(cert_rule.deadline_hours) if (cert_rule and cert_rule.deadline_hours) else 6.0
    rule_status = cert_rule.status if cert_rule else "needs_legal_verification"
    rule_ref = (
        f"cert_in_incident_reporting (v{rules.version}: {cert_rule.source if cert_rule else 'CERT-In 2022'})"
    )

    detected = inp.detected_at if inp.detected_at.tzinfo else inp.detected_at.replace(tzinfo=UTC)
    ref_now = inp.reported_at or datetime.now(UTC)
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=UTC)
    deadline = detected + timedelta(hours=deadline_hours)
    hours_rem = round((deadline - ref_now).total_seconds() / 3600.0, 2)

    safe_summary = scrub_secrets(inp.summary)
    safe_log = scrub_secrets(inp.log_excerpt)
    combined = f"{safe_summary}\n{safe_log}"
    cat = classify_cert_in_category(combined)

    iocs = sorted(
        {
            *(scrub_secrets(i) for i in inp.indicators),
            *_IPV4.findall(combined),
            *_SHA256_RE.findall(combined),
        }
    )

    if llm is not None:
        red = Redactor()
        prompt = (
            f"Category: {cat}\nSummary: {red.redact(safe_summary)}\n"
            f"Affected systems: {red.redact(', '.join(inp.affected_systems) or 'unspecified')}\n"
            f"IOCs count: {len(iocs)}"
        )
        narrative = red.restore(
            llm.chat(
                "reason",
                "Write a factual 3-sentence incident notification summary for CERT-In using ONLY provided facts.",
                prompt,
            )
        )
    else:
        narrative = (
            f"Incident {inp.incident_id} ({cat}) affecting {len(inp.affected_systems) or 1} system(s) "
            f"was detected at {detected.isoformat()}. Initial assessment: {safe_summary} "
            f"Containment and 180-day forensic log preservation procedures have been initiated."
        )

    md_lines = [
        f"# CERT-In Cyber Security Incident Notification Draft — {inp.incident_id}",
        "",
        f"- **Organisation / Client:** {inp.client_name}",
        f"- **CERT-In Category:** {cat}",
        f"- **Detected At (UTC):** {detected.isoformat()}",
        f"- **6-Hour Reporting Deadline (UTC):** {deadline.isoformat()}",
        f"- **Hours Remaining at Draft Time:** {hours_rem}h",
        f"- **Regulatory Rule Reference:** {rule_ref} *(status: {rule_status})*",
        "",
        "## Incident Summary",
        narrative,
        "",
        "## Affected Systems",
        *([f"- {s}" for s in inp.affected_systems] or ["- Under active scoping"]),
        "",
        "## Observed Indicators of Compromise (Scrubbed)",
        *([f"- `{ioc}`" for ioc in iocs] or ["- None extracted yet"]),
        "",
        "## Mandatory 180-Day Log & Containment Checklist",
        *[f"- [ ] {item}" for item in _CHECKLIST],
    ]

    return IncidentDraft(
        incident_id=inp.incident_id,
        client_name=inp.client_name,
        cert_in_category=cat,
        detected_at=detected,
        reporting_deadline=deadline,
        hours_remaining=hours_rem,
        deadline_hours_rule=deadline_hours,
        rule_ref=rule_ref,
        rule_status=rule_status,
        affected_systems=inp.affected_systems,
        scrubbed_iocs=iocs,
        preservation_checklist=_CHECKLIST,
        narrative=narrative,
        markdown_draft="\n".join(md_lines),
    )


def load_incident_file(
    path: str | Path, client_name: str = "Client", detected_at: datetime | None = None
) -> IncidentInput:
    p = Path(path)
    text = p.read_text(encoding="utf-8")
    if p.suffix.lower() == ".json":
        return IncidentInput.model_validate(json.loads(text))
    if p.suffix.lower() in (".yaml", ".yml"):
        import yaml

        return IncidentInput.model_validate(yaml.safe_load(text))
    return IncidentInput(
        incident_id=f"INC-{p.stem.upper()}",
        client_name=client_name,
        detected_at=detected_at or datetime.now(UTC),
        summary=text.splitlines()[0][:240] if text.splitlines() else "Raw security log incident",
        log_excerpt=text[:12000],
    )


def render_incident_docx(draft: IncidentDraft, out_path: str | Path) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = Document()
    doc.add_heading(f"CERT-In Incident Notification Draft: {draft.incident_id}", level=0)
    doc.add_paragraph(
        f"Client: {draft.client_name} | Category: {draft.cert_in_category} | "
        f"Deadline (UTC): {draft.reporting_deadline.isoformat()}"
    )
    doc.add_heading("Incident Summary", level=1)
    doc.add_paragraph(draft.narrative)
    doc.add_heading("Affected Systems", level=1)
    for sys_name in draft.affected_systems or ["Under active scoping"]:
        doc.add_paragraph(sys_name, style="List Bullet")
    doc.add_heading("Observed IOCs (Scrubbed)", level=1)
    for ioc in draft.scrubbed_iocs or ["None extracted"]:
        doc.add_paragraph(ioc, style="List Bullet")
    doc.add_heading("Mandatory 180-Day Log & Containment Checklist", level=1)
    for item in draft.preservation_checklist:
        doc.add_paragraph(item, style="List Bullet")
    doc.save(str(p))
    return p
