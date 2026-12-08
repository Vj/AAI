# Staarken AAI — Agent Capability & Tool Permission Matrix

Every specialized agent in `src/aai/agents/registry.py` runs strictly inside the controlled workflow (`Understand → Plan → Retrieve → Execute → Analyse → Verify → Human Review → Deliver`) and may only invoke tools explicitly listed in `ToolRegistry` allowlists (`src/aai/core/tools.py`).

| Agent ID | Responsibility | Allowed Tools | Prohibited Capabilities | Approval Required Before Delivery |
|---|---|---|---|---|
| `vapt` | Scan ingestion, cross-tool correlation, attack paths, CVE/CVSS/KEV write-ups, retests | `vapt.ingest_scan`, `vapt.suggest_attack_paths`, `vapt.retest_diff`, `docs.extract`, `intel.lookup_cve` | Cannot alter `reviewer_approved`, cannot execute exploits or live network scans | Yes (`Report.release_blockers()` + 4-eyes) |
| `grc` | ISO 27001:2022 SoA, risk assessment/treatment plans, CAPA, crosswalks, audit checklists | `grc.assess_crosswalk`, `grc.generate_soa`, `grc.generate_rtp`, `docs.extract` | Cannot mark external legal rules verified | Yes (`admin`/`reviewer` sign-off) |
| `threat_intel` | Offline KEV/EPSS validation, CVE correlation, IOC & feed summaries | `intel.lookup_cve`, `intel.feed_status` | Outbound HTTP blocked when `AAI_OFFLINE=true` | Informational / verified timestamps |
| `contract` | MSA/NDA/DPA playbook checks, version diff, tracked redlines & comments | `contract.review_file`, `contract.compare_versions`, `docs.extract`, `docs.compare` | Cannot waive `needs_legal_verification` rules | Yes (`ContractReleaseBlocked`) |
| `redteam` | MITRE ATT&CK timeline, MTTD metrics, detection gaps, Mermaid attack paths | `redteam.build_report` | **Report-only:** zero offensive/C2/scanning execution tools | Yes (human review) |
| `vciso` | Consolidated risk register, SLA breach tracking, recurring CWEs, board digests | `vciso.build_digest`, `grc.assess_crosswalk` | Cannot modify underlying finding approvals | Yes (management sign-off) |
| `incident` | CERT-In Directions 2022 6h notification draft & 180-day log checklist | `incident.draft_certin`, `intel.lookup_cve`, `docs.extract` | Cannot submit externally automatically | Yes (partner review) |

## Enforcement Rules
- Calling an unregistered or unallowlisted tool raises `ToolPermissionError` and logs `tool.denied` to `audit_log`.
- All tool inputs and outputs are validated via Pydantic models before and after execution.
- Prompt-injection strings detected inside documents or scan payloads (`core/redaction.py`) never trigger tool calls and force human review.
