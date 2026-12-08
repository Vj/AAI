# Staarken AAI — Codebase Gap Assessment & Phased Enhancement Roadmap

**Organization:** Staarken InfoSec LLP  
**Baseline Assessed:** Commit `e1dcda9` (Phases 1–4, Offline LLM Ops & Governance, DLP Gate, KB Indexer, PDF Contracts, CERT-In 6h Drafter, Offline Portal)

---

## 1. Gap Assessment Matrix (Sections 1–14)

| Req. Section | Capability Area | Status | Currently Implemented (Reusable) | Missing / Gaps Identified |
|---|---|---|---|---|
| **2** | **Central Agent Orchestrator** | **Gap -> Sprint 1** | `agents/vapt/graph.py` (VAPT-only LangGraph flow) | No natural-language planner, multi-agent task graph, parallel step dispatch, idempotency cache, timeout/cancel recovery, or structured `AgentMessage` bus |
| **3A** | **VAPT Intelligence Agent** | **Mostly Implemented** | 8 parsers, dedupe, cross-tool correlation, CVSS/KEV/EPSS, retest diff, DOCX/CSV/PDF, DLP gate | Missing multi-finding advisory attack-path chaining (`suggest_attack_paths`) |
| **3B** | **GRC & Compliance Agent** | **Partial** | `controls.yaml`, `crosswalk.py`, `xlsx.py`, Prowler/ScoutSuite/Trivy parsers | Missing ISO 27001:2022 Statement of Applicability (SoA), Risk Treatment Plan (RTP), CAPA tracking, and internal audit checklist generation |
| **3C** | **Threat Intelligence Agent** | **Partial** | `scoring/intel.py` (`import_bundle`, KEV/EPSS offline cache, `lookup_cve_intel`) | Missing asset-to-threat correlation summaries & dedicated agent interface |
| **3D** | **Contract Intelligence Agent** | **Mostly Implemented** | `rules.py`, `pdf_extract.py`, `review.py`, `redline.py` (OOXML tracked changes + comments + legal gate) | Missing contract version-to-version comparison (`compare_contract_versions`) |
| **3E** | **Red Team Agent** | **Implemented** | `redteam/report.py` (MITRE ATT&CK timeline, MTTD, Mermaid attack graph, MD/DOCX, report-only) | Needs orchestrator tool binding & golden eval coverage |
| **3F** | **vCISO Agent** | **Implemented** | `vciso/workflows.py` (cross-engagement SLA register, KEV priority, recurring CWEs, ARQ digest job) | Needs orchestrator integration & management summary alignment |
| **4 & 9** | **Shared RAG & Document Intelligence** | **Partial** | `qdrant_store.py`, `reranker.py`, `hybrid.py`, `indexer.py`, `pdf_extract.py` | Missing unified `DocumentProcessor` (XLSX/CSV/XML table & metadata extraction, version diffing, conflict/staleness detection, OCR adapter, org-shared vs client-scoped access control, paragraph/table citations) |
| **5** | **Agentic Workflow & Tool Execution** | **Gap -> Sprint 1** | `redaction.py`, `audit.py` | Missing central `ToolRegistry`, per-agent tool allowlists, runtime I/O schema validation, timeouts, and indirect prompt-injection tool block tests |
| **6** | **AI Accuracy & Verification Engine** | **Partial** | VAPT `enrich.py` checks (CVE/IP/URL), `Report.release_blockers()`, `dlp.py` | Missing unified independent `Verifier` separating AI confidence from measured validation (`evidence_coverage_score`, deterministic re-verification of CVSS/compliance/SLA/CERT-In math) |
| **7** | **Model Management & Optimization** | **Partial** | `models.yaml`, `litellm/config.yaml`, `llm.py` (telemetry, JSON Schema mode, cache), `governance.py` | Missing per-agent model routing map, hardware profiler (`CPU/RAM/disk/Ollama`), and automated model benchmarking/comparison (`llm benchmark`) |
| **8** | **AI Evaluation & Improvement** | **Partial** | `eval_ops.py` (VAPT golden suite + `--compare`), `flywheel.py` | Missing multi-agent golden suites (Contracts, GRC, Threat Intel, Red Team, vCISO), prompt-injection & permission-enforcement eval cases |
| **10** | **Unified Command Centre UI** | **Partial** | `portal.py` (5 tabs) and `routes/vapt.py` (`/vapt/ui`) | Missing unified 13-section Command Centre (AI Assistant, Document Intel, Knowledge Centre, Agent Mgmt, Model Mgmt, dedicated Approval Queue) |
| **11** | **Enterprise Security & Offline** | **Partial** | `AAI_OFFLINE=true`, `is_local_endpoint()`, Postgres RLS, `dlp.py`, `client purge` | Missing socket-level network isolation verification tests, OIDC/SSO (scheduled Sprint 3), and encrypted backup/restore verification script |
| **12** | **Performance & Scalability** | **Partial** | ARQ `workers/tasks.py`, `/vapt/runs/async`, LLM memory cache | Needs parallel orchestrator steps, tenant-isolated caching, hardware benchmarking, graceful degradation |

---

## 2. Architectural Weaknesses & Security Gaps to Address

1. **Unchecked direct function calls between agents:** Without a `ToolRegistry` allowlist, future agent extensions could invoke unauthorized side-effecting helpers.
2. **Lack of cross-agent plan state & recovery:** Only VAPT runs persist intermediate checkpoints; multi-step user tasks spanning documents -> VAPT -> compliance -> vCISO lack idempotent orchestration recovery.
3. **Combined confidence vs measured validation:** `EnrichedFields.confidence` currently reflects self-reported LLM confidence; an independent verifier must compute deterministic evidence coverage and block approval on unverified math/citations.
4. **Cross-document staleness & org-shared KB isolation:** `qdrant_tenant_filter` currently isolates `client_id`, but needs explicit support for read-only organization-wide Staarken baselines (`org_shared`) without ever risking cross-client reads.
5. **Backup & restore gap:** Postgres RLS and JSONL audit files exist, yet there is no verified offline backup/restore bundle workflow.

---

## 3. Phased Development Roadmap

| Phase / Sprint | Scope & Module Ownership | Dependencies | Acceptance Criteria & Verification |
|---|---|---|---|
| **Sprint 1 (Implemented Now — Agentic Core)** | **Core (`core/`):** `tools.py`, `orchestrator.py`, `verifier.py`, `documents.py`, `benchmark.py`<br>**Agents (`agents/`):** `registry.py`, `vapt/attack_paths.py`, `compliance/grc.py`, `contracts/review.py` (diff)<br>**API/UI/Scripts:** `routes/orchestrator.py`, upgraded 13-section `portal.py`, `scripts/backup_restore.py`, `docs/*` | Existing Phase 1–4 runtime, Pillow, FastAPI, Pydantic | - Natural-language task decomposes into sequential/parallel plan, executes allowlisted tools, pauses at mandatory human approval gate, and recovers idempotently<br>- Unauthorized agent->tool call raises `ToolPermissionError`<br>- `Verifier` separates `evidence_coverage_score` from LLM confidence<br>- Negative tenant isolation, prompt-injection, and socket-level offline tests pass |
| **Sprint 2 (Implemented Now — Knowledge & Multi-Agent Eval)** | **RAG (`retrieval/`):** `service.py` (`SharedKnowledgeService` client + read-only `org_shared` KB, table/PDF/DOCX citations, conflict detection, Qdrant `include_org_shared` wiring)<br>**LLM Ops (`core/`):** `llm.py` (`fit_prompt_to_budget`, per-agent routing & ordered fallback), `benchmark.py` (JSON + Markdown multi-agent benchmark)<br>**Eval (`core/eval_ops.py`):** Multi-agent golden + security gate evaluators (`--all-agents`) + `/kb/*` & `/governance/eval` API/Portal/CLI | Sprint 1 `documents.py` + optional Qdrant + local Ollama | - `aai eval run --all-agents` passes golden datasets across all 7 agents + negative security/isolation gates<br>- `aai kb index --org-shared` / `GET /kb/search` isolate clients and detect policy conflicts<br>- `aai llm benchmark --all-agents` outputs JSON + Markdown benchmark reports |
| **Sprint 3 (Implemented Now — Enterprise Auth, Durability & Document Safety)** | **Auth (`api/deps.py`):** Internal OIDC/JWT validation (`AAI_AUTH_MODE=oidc` disables dev tokens) + MFA claims (`AAI_REQUIRE_MFA_FOR_APPROVAL`)<br>**Persist (`init.sql`, `core/db.py`, `orchestrator.py`):** `orchestrator_plans` RLS table, LangGraph `PostgresSaver` helper, atomic crash-safe writes<br>**Docs & Rollback:** `validate_safe_document()` ZIP/bomb guards, OCR provenance warnings, `rollback_model_tier()` snapshots | Optional Postgres container + `PyJWT` (`offline`) | - Production `oidc` mode rejects `AAI_DEV_TOKENS` and enforces JWT signature + MFA on approvals<br>- Orchestrator & workbench state writes atomically and mirrors to Postgres RLS `orchestrator_plans`<br>- Malicious oversized/traversal ZIPs blocked before parsing |
| **Sprint 4 (Implemented Now — Production Hardening & Connectors)** | **Ops & Network:** Docker `internal: true` network (`docker-compose.yml`), runtime `offline_socket_guard()` + `verify_network_isolation()`, `enforce_retention_policy()`<br>**Connectors & Backups:** Self-hosted DefectDojo/Jira ticket export (`integrations/tickets.py`), `backup_restore.py verify` + encrypted SHA-256 verification, cross-platform `eval-all` / `network-check` | Host environment (`dev.ps1` / `Makefile` / Docker Compose) | - `verify_network_isolation()` actively blocks public TCP egress while permitting loopback/local targets<br>- `backup_restore.py` passes encrypted create -> verify -> restore SHA-256 chain<br>- Approved VAPT findings export to DefectDojo/Jira with offline egress protection |
