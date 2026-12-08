# Staarken AAI — API Reference

Base URL (local offline): `http://127.0.0.1:8000`  
Authentication: `Authorization: Bearer <token>` supporting verified OIDC/JWT (`AAI_AUTH_MODE=oidc` + `AAI_JWT_SECRET` / `AAI_JWT_PUBLIC_KEY_PATH` + optional `AAI_REQUIRE_MFA_FOR_APPROVAL=true`) and dev/pilot `AAI_DEV_TOKENS` (`{client_id, role, actor}`).

## Core & Portal
- `GET /health` — Service health & version.
- `GET /portal` — Unified 13-section Offline AI Command Centre UI.

## Central Agent Orchestrator & Document Intelligence (`/orchestrator`, `/documents`)
- `POST /orchestrator/plan` — Create an `ExecutionPlan` from natural-language instruction (`{instruction, params}`).
- `POST /orchestrator/plans/{plan_id}/execute` — Execute sequential/parallel allowlisted steps (`?use_kb=true&include_org_shared=true`), run `Verifier`, and pause at `awaiting_approval`.
- `POST /orchestrator/plans/{plan_id}/approve` *(reviewer/admin)* — Approve or reject (`{approved, notes}`) before final delivery.
- `POST /orchestrator/plans/{plan_id}/cancel` — Cancel an active/pending plan.
- `GET /orchestrator/plans` / `GET /orchestrator/plans/{plan_id}` — List and inspect plan execution history & `AgentMessage` logs.
- `GET /orchestrator/agents` / `GET /orchestrator/tools` — Inspect agent registry & tool allowlists.
- `POST /documents/extract` — Extract structured text, tables, metadata, and provenance chunks (`.pdf`, `.docx`, `.xlsx`, `.csv`, `.txt`, `.json`, `.xml`).
- `POST /documents/compare` — Compare two document versions (diff summary + added/removed lines).

## Knowledge Centre (`/kb`)
- `POST /kb/index` — Upload and index reference/policy documents into tenant KB or admin/reviewer-governed read-only `org_shared` KB (`?domain=vapt&shared_org=false&version=1.0`).
- `GET /kb/search` — Search tenant-private (+ optional read-only `org_shared`) KB with citations & conflict alerts (`?q=...&domain=vapt&k=6&include_org_shared=true`).
- `GET /kb/documents` — List indexed KB documents visible to the tenant across domains.

## Phase 1: VAPT & Threat Intel (`/vapt`)
- `GET /vapt/ui` — Standalone VAPT Reviewer Workbench.
- `POST /vapt/ingest` — Parse & optionally cross-correlate scan uploads (`.xml`, `.nessus`, `.json`, `.sarif`, `.jsonl`, `.yaml`).
- `POST /vapt/runs` / `POST /vapt/runs/async` — Create synchronous or background (`202`) VAPT enrichment run (`?stub=true&correlate=true&use_rag=true`).
- `GET /vapt/jobs/{job_id}` — Poll background enrichment job status.
- `GET /vapt/runs` / `GET /vapt/runs/{engagement_id}` — List or fetch engagement run.
- `PATCH /vapt/runs/{engagement_id}/findings/{finding_id}` *(reviewer/admin)* — Edit write-up/CVSS/status (logged to `corrections`) and approve finding.
- `POST /vapt/runs/{engagement_id}/approve` *(reviewer/admin)* — Finalize executive summary and enforce `Report.release_blockers()`.
- `GET /vapt/runs/{engagement_id}/docx` — Download DLP-verified `.docx` deliverable.
- `GET /vapt/intel/{cve}` — Offline KEV + EPSS lookup.

## Phase 2–4 & Incident (`/contracts`, `/compliance`, `/cloud`, `/redteam`, `/vciso`, `/incident`)
- `POST /contracts/review` / `POST /contracts/redline` *(reviewer/admin)* — Playbook deviation check and tracked OOXML redline `.docx`.
- `POST /contracts/compare` — Compare two contract versions and summarize clause changes.
- `POST /compliance/assess` / `POST /compliance/xlsx` — Multi-framework crosswalk (`iso27001_2022`, `soc2`, `dpdp`, `cert_in`) & multi-sheet `.xlsx`.
- `POST /grc/bundle` — Generate ISO 27001:2022 Statement of Applicability (SoA), Risk Treatment Plan (RTP), audit checklist, and CAPA summary.
- `POST /cloud/ingest` — Parse offline Prowler, ScoutSuite, Trivy JSON, or SARIF snapshots.
- `POST /redteam/report` — Generate Red Team MITRE ATT&CK metrics, detection gaps, and Mermaid graph.
- `GET /vciso/digest` — Aggregate approved client reports into SLA & KEV risk register.
- `POST /incident/draft` — Draft CERT-In 6-hour incident notification and 180-day log checklist.

## LLM Ops & Governance (`/governance`)
- `GET /governance/status` *(reviewer/admin)* — Air-gap compliance, model inventory, rule manifest, hardware profile, telemetry summary.
- `GET /governance/telemetry` *(reviewer/admin)* — Recent privacy-safe LLM call telemetry.
- `GET /governance/evidence-pack` *(reviewer/admin)* — SHA-256–checksummed Audit & Zero-Egress Governance Pack.
- `GET /governance/corrections` / `POST /governance/promote` *(reviewer/admin)* — Consultant edit metrics and finding library promotion.
- `POST /governance/benchmark` *(admin)* — Run offline model benchmark across configured tiers (`?all_agents=true` includes all 7 agents + JSON & Markdown reports).
- `POST /governance/eval` *(reviewer/admin)* — Execute golden & negative security evaluation suite (`?all_agents=true&live=false`).
- `GET /governance/network-isolation` *(reviewer/admin)* — Run active socket/Docker/proxy network isolation verification (`?probe_external=true`).
- `POST /governance/model-rollback` *(admin)* — Snapshot `configs/models.yaml` and roll back a tier model (`{tier, target_model}`).
- `POST /governance/retention` *(admin)* — Inspect or purge aged client artifacts (`?max_age_days=365&dry_run=true`).

## Self-Hosted Offline / LAN Integrations (`/integrations`)
- `POST /integrations/tickets` *(reviewer/admin)* — Export approved VAPT findings into normalized DefectDojo/Jira JSON outbox files (`{engagement_id, target, project_key, approved_only}`) with optional LAN-verified `push_url`.
