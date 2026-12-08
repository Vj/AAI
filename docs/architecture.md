# AAI architecture (Phases 1–4)

- **Phase 1 (VAPT):** `scan -> ingestion (defusedxml, dedupe, cross-tool correlation) -> scrub secrets -> redact + Qdrant KB grounding -> wrap untrusted -> LLM (JSON Schema constrained + telemetry) -> restore -> deterministic guards (CVE + IP/URL grounding + KEV/EPSS) -> CVSS -> HUMAN REVIEW GATE (CLI / Offline Portal / async ARQ) -> ExecutiveSummary -> Report -> docxtpl + Pillow chart/logo / CSV / PDF -> Outbound DLP Gate`
- **Phase 2 (Contracts):** `DOCX/PDF/text -> clause classification -> deterministic playbook + breach_notification.yaml checks -> needs_legal_verification gate -> tracked OOXML redlines + Word comments -> Outbound DLP Gate`
- **Phase 3 (Compliance & Cloud):** `EvidenceItem + offline Prowler/ScoutSuite/Trivy findings -> controls.yaml crosswalk (ISO 27001:2022, SOC 2, DPDP, CERT-In) -> multi-sheet .xlsx`
- **Phase 4 (Red Team & vCISO):** `report-only MITRE ATT&CK timelines, MTTD metrics & Mermaid attack paths; cross-engagement vCISO SLA risk registers & scheduled digests`
- **LLM Ops & Governance:** `offline egress guard (loopback/LAN only) -> privacy-safe telemetry (prompt hashes, tokens, retries) -> model/rule/prompt SHA-256 manifest -> golden regression gate -> corrections-to-library flywheel -> tamper-verified Governance Evidence Pack`

Principles
1. LLM authors text only. Code computes scores, severities, counts, SLA status, and release gates.
2. Untrusted data (scans, uploads) is scrubbed, redacted, wrapped, and never given tools.
3. Tenant isolation is enforced in three places: Qdrant filter, Postgres RLS, and TenantContext.require().
4. Rules (deadlines, playbooks) live in versioned YAML, marked `needs_legal_verification` until signed off.
5. Nothing ships without reviewer approval (`Report.release_blockers()` + 4-eyes check). Offline by default (`AAI_OFFLINE=true`).
