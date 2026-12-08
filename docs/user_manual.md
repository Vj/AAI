# Staarken AAI — Team User & Operations Manual

**Staarken InfoSec LLP | In-House Offline Security Automation Platform (Windows & macOS)**

---

## 1. Platform Overview & Core Security Guarantees

Staarken AAI automates report drafting, contract redlining, compliance crosswalks, Red Team timelines, and vCISO risk registers **entirely offline** (`AAI_OFFLINE=true`).

1. **Zero Cloud LLM Egress:** All AI calls stay on `127.0.0.1` or approved private LAN hosts via LiteLLM + Ollama. Outbound public LLM endpoints (e.g. `api.openai.com`) are blocked at runtime.
2. **LLM Writes Prose Only:** CVSS scores, severity bands, finding IDs, SLA breaches, compliance percentages, and release gates are computed deterministically in Python—never by the LLM.
3. **Defense Against Untrusted Scan Data:** Secrets (Bearer tokens, cookies, passwords, JWTs, AWS keys, URL credentials) are masked before storage/rendering, and prompt-injection text inside scans automatically flags `needs_human_review`.
4. **3-Layer Tenant Isolation:** Every client dataset is isolated via `TenantContext.require()`, PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`), and tenant-filtered Qdrant queries.
5. **Mandatory Human & 4-Eyes Gate:** No VAPT report renders for delivery until every finding is reviewer-approved and the reviewer is different from the engagement testers.

---

## 2. Installation & First-Time Setup (Windows & macOS)

### Prerequisites (Both OS)
- **Python 3.12+** (recommended: 3.12 or 3.13; works on 3.14 as well)
- **Docker Desktop** (or OrbStack on macOS) with Docker Compose v2
- **Ollama** installed natively on the host for GPU acceleration (Metal on Apple Silicon Mac; CUDA/DirectML/CPU on Windows)
- **Node.js 18+** (only required if modifying `tools/template_builder/build_template.js`)

---

### Option A: Windows 11 (PowerShell)

1. **Allow the task runner for the current PowerShell session:**
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   ```
2. **Create `.env` and update passwords & dev tokens:**
   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```
3. **Create `.venv` and install all dependencies:**
   ```powershell
   .\dev.ps1 install
   .venv\Scripts\Activate.ps1
   ```
4. **Verify offline unit tests & linter:**
   ```powershell
   .\dev.ps1 test
   .\dev.ps1 lint
   ```
5. **Start local Docker backing services (Postgres, Qdrant, Redis, LiteLLM) & pull Ollama models:**
   ```powershell
   .\dev.ps1 up
   .\dev.ps1 pull-models
   .\dev.ps1 ping
   .\dev.ps1 governance
   ```

---

### Option B: macOS (Apple Silicon / Intel — Terminal `zsh` / `bash`)

1. **Create `.env` and update passwords & dev tokens:**
   ```bash
   cp .env.example .env
   ```
2. **Create `.venv` and install all dependencies:**
   ```bash
   make install
   source .venv/bin/activate
   ```
3. **Verify offline unit tests & linter:**
   ```bash
   make test
   make lint
   ```
4. **Start local Docker backing services & pull Ollama models (uses Apple Silicon Metal GPU natively):**
   ```bash
   make up
   make pull-models
   make ping
   make governance
   ```

> **Note for Apple Silicon (`arm64`) Macs:** Docker Desktop / OrbStack natively pulls `linux/arm64` images for Postgres 16, Qdrant, Redis, and LiteLLM. If transferring Docker images from another machine for an air-gap install, ensure matching `--platform linux/arm64` (Mac) or `linux/amd64` (Windows/Linux) archives.

---

### Air-Gapped Server Deployment (Staging PC -> Offline Host)

On an internet-connected staging machine matching the target OS/architecture:
1. **Python wheelhouse:**
   `pip download -d wheelhouse -e ".[dev,retrieval,persist,workers,compliance]"`
   Install offline on target: `pip install --no-index --find-links wheelhouse -e ".[dev,retrieval,persist,workers,compliance]"`
2. **Docker images:**
   `docker save -o aai_images.tar postgres:16 qdrant/qdrant:latest redis:7-alpine ghcr.io/berriai/litellm:main-stable`
   Load offline: `docker load -i aai_images.tar`
3. **Ollama & FastEmbed models:**
   Pull `qwen2.5:7b` and `qwen2.5:14b` in Ollama and copy `~/.ollama/models` (macOS) or `%USERPROFILE%\.ollama\models` (Windows). Cache FastEmbed embeddings (`BAAI/bge-small-en-v1.5`, `Qdrant/bm25`, `BAAI/bge-reranker-base`) into `data/models/fastembed/` (or set `AAI_FASTEMBED_CACHE_DIR`).
4. **Threat Intel bundle (`kev.json` + `epss.csv` + `manifest.sha256`):**
   Transfer the signed `.zip`/`.tar.gz` bundle to the offline host and import:
   ```bash
   aai intel import intel_bundle.zip
   ```

---

## 3. Team Roles & Access Configuration (RBAC)

Configure bearer tokens in `.env` under `AAI_DEV_TOKENS` (for local/LAN pilot; replace with internal OIDC/SSO before shared production):

```json
AAI_DEV_TOKENS={"tok-tester-01":{"client_id":"acme","role":"consultant","actor":"Tester A"},"tok-reviewer-01":{"client_id":"acme","role":"reviewer","actor":"Reviewer X"},"tok-admin-01":{"client_id":"acme","role":"admin","actor":"SecOps Admin"}}
```

| Role | Allowed Operations | Restricted Operations |
|---|---|---|
| `consultant` | Ingest scans, create VAPT runs, lookup intel, run Phase 2/3/4 drafts, view corrections | Cannot approve findings, finalize reports, redline contracts, or promote library entries |
| `reviewer` | Everything in `consultant` + edit/approve findings, finalize VAPT `.docx`, export contract redlines, promote library entries, view governance packs | Cannot run DB rule sync (`admin`) |
| `admin` | Full operational & governance access + client purge & DB rule sync | — |

---

## 4. Daily Operations by Phase

### Phase 1: VAPT Pipeline (CLI + Offline Reviewer Workbench)

**Supported scan formats:** Burp Suite XML (`.xml`), Nessus (`.nessus`), Nmap XML (`.xml`), OWASP ZAP JSON (`.json`), SARIF 2.1.0 (`.sarif`/`.json`), Nuclei JSON/JSONL (`.json`/`.jsonl`), APK static analysis JSON, and Manual Findings (`.yaml`/`.json`).

#### Option 1 — CLI Workflow
1. **Preview ingested & correlated findings:**
   ```bash
   aai vapt ingest scan.xml --correlate
   ```
2. **Run full pipeline with human approval gate:**
   ```bash
   aai vapt run scan.xml -e tests/fixtures/engagement.json --correlate --out data/outputs/acme/report.docx
   ```
   *(Add `--stub` to test pipeline end-to-end without running Ollama; add `--persist` when Postgres is up.)*
3. **Run a Retest against a prior approved JSON report:**
   ```bash
   aai vapt retest data/outputs/acme/report.json new_scan.xml --out data/outputs/acme/retest_report.docx
   ```
4. **Export sanitized CSV finding register:**
   ```bash
   aai vapt export data/outputs/acme/report.json --csv-out data/outputs/acme/findings.csv
   ```

#### Option 2 — Unified AI Command Centre, Orchestrator & Async Queue
1. **Start the local API server:**
   - Windows: `.\dev.ps1 serve`
   - macOS: `make serve`
2. Open **`http://127.0.0.1:8000/portal`** in any browser (all 13 Command Centre sections, zero external CDN assets; `/vapt/ui` remains available for direct VAPT-only access).
3. Or run natural-language multi-agent orchestration from CLI:
   ```bash
   aai orchestrate "Analyse VAPT scan and generate ISO 27001 SoA" --client-id acme --scan scan.xml
   ```
4. Use `POST /vapt/runs/async` + `GET /vapt/jobs/{job_id}` for large 500+ finding scans, index tenant or `org_shared` docs via `aai kb index <dir> --client-id <cid> --domain vapt` (`--org-shared --role admin`), search with `aai kb search "<query>" --client-id <cid>`, pass `--pdf --logo logo.png` to `aai vapt render`, benchmark tiers/agents with `aai llm benchmark --all-agents`, and run encrypted backups via `scripts/backup_restore.py`. Every `.docx` passes the **Outbound DLP Gate** before release.

---

### Phase 2: Contract Review & Tracked Redlines

Playbook & regulatory deadlines live in `configs/rules/contract_playbook.yaml` and `configs/rules/breach_notification.yaml`.

1. **Review an MSA / DPA / NDA (`.docx`, `.pdf`, or `.txt`) and inspect deviations:**
   ```bash
   aai contracts review client_msa.docx
   ```
2. **Generate a tracked-changes Word document with margin comments:**
   ```bash
   aai contracts review client_msa.docx --out data/outputs/acme/msa_redlined.docx
   ```
   - **Legal Verification Gate:** If a cited rule in `configs/rules/breach_notification.yaml` (e.g. `cert_in_incident_reporting` or `dpdp_breach_intimation`) has `status: needs_legal_verification`, export is **blocked by default**. Once Staarken's legal counsel verifies the current statutory text, update `status: verified`, `verified_on`, and `verified_by` in YAML (for internal drafts only, pass `--allow-unverified`).
   - API routes: `POST /contracts/review` and `POST /contracts/redline`.

---

### Phase 3: Compliance Crosswalk & Read-Only Cloud Audit

Controls live in `configs/crosswalk/controls.yaml` mapped across **ISO/IEC 27001:2022, SOC 2, DPDP Act 2023, and CERT-In**.

1. **Parse an offline cloud/IaC export (Prowler JSON/OCSF, ScoutSuite JS/JSON, Trivy JSON, SARIF):**
   ```bash
   aai cloud ingest prowler_output.json
   ```
2. **Assess client evidence + cloud findings and generate a multi-sheet `.xlsx` matrix:**
   ```bash
   aai compliance assess evidence.json --cloud prowler_output.json --client-id acme --out data/outputs/acme/crosswalk.xlsx
   ```
   - API routes: `POST /cloud/ingest`, `POST /compliance/assess`, `POST /compliance/xlsx`.

---

### Phase 4: Red Team Reporting & vCISO Risk Register

1. **Red Team (strictly report-only — no execution tools):**
   Prepare a chronological operator log JSON/YAML (`engagement_id`, `client_name`, `objective`, `steps[]` with `tactic`, `technique_id`, `source_node`, `target_node`, `outcome`, `blue_team_detected`, `detection_latency_minutes`) and generate Markdown (with Mermaid attack graph) or `.docx`:
   ```bash
   aai redteam report ops_log.json --out data/outputs/acme/redteam.md
   aai redteam report ops_log.json --out data/outputs/acme/redteam.docx
   ```
2. **vCISO Cross-Engagement Risk Register & SLA Digest:**
   Aggregate all approved `.json` reports for a client (`Critical=7d`, `High=30d`, `Medium=90d`, `Low=180d` SLAs + CISA KEV flagging):
   ```bash
   aai vciso digest data/outputs/acme --client-id acme --out data/outputs/acme/vciso_digest.md
   ```
3. **CERT-In 6-Hour Incident Triage & Notification Drafter:**
   Convert SIEM/firewall logs or incident JSON into a classified CERT-In notification draft (exact 6h deadline + 180-day log checklist, with secrets scrubbed):
   ```bash
   aai incident draft alert_log.txt --client-name "Acme Payments" --out data/outputs/acme/certin_6h.md
   ```
   - API route: `POST /incident/draft` (also available inside the **Phase 4 & CERT-In 6h** tab of `/portal`).

---

## 5. Offline Threat Intel, LLM Ops & Governance

| Task | Command | Purpose |
|---|---|---|
| Check air-gap & model posture | `aai llm governance --verify-network` | Verifies `AAI_OFFLINE=true`, active socket isolation, Docker `internal: true` network, LiteLLM `telemetry: false`, and latency stats |
| Roll back model tier | `aai llm rollback reason qwen2.5:7b` | Snapshots `configs/models.yaml` and switches tier model with audit provenance |
| Export DefectDojo / Jira tickets | `aai vapt export-tickets report.json --target defectdojo` | Generates vetted ticket payloads from approved findings only |
| Enforce artifact retention | `aai audit retention --days 365` (`--apply`) | Lists or purges aged temporary uploads/outputs while preserving immutable audit chains |
| Verify encrypted backups | `python scripts/backup_restore.py verify aai_backup.zip --password-env AAI_BACKUP_KEY` | Decrypts and verifies every file's SHA-256 manifest non-destructively |
| Import offline KEV / EPSS | `aai intel import bundle.zip` | Loads signed CISA KEV + FIRST EPSS caches offline with SHA-256 verification |
| Lookup cached CVE intel | `aai intel lookup CVE-2024-9999` | Instant offline lookup against local `kev.json` + `epss.json` |
| Run golden & security eval suite | `aai eval run --all-agents` (or `--live`) | Validates all 7 agents plus prompt-injection, allowlist & tenant-isolation security gates |
| Benchmark tiers & agents | `aai llm benchmark --all-agents` | Profiles CPU/RAM/disk, tier latency/accuracy, and writes JSON + Markdown reports |
| Index / search governed KB | `aai kb index <path> --client-id acme` / `aai kb search "<q>" --client-id acme` | Indexes local/Qdrant docs (`--org-shared --role admin` for Staarken baselines) with citations & conflict detection |
| Gate a model swap | `aai eval run --live --compare data/outputs/eval/run_baseline.json` | Fails exit code if any previously passing test regresses |
| Review consultant rewrites | `aai vapt corrections --client-id acme` | Shows which fields/findings consultants rewrite most often |
| Promote vetted fix | `aai vapt promote ENG-01 VAPT-001 --client-id acme --slug broken-auth` | Redacts client terms and adds an approved finding to `data/finding_library/` |
| Verify audit hash chain | `aai audit verify` (or `--client-id acme`) | Detects any tampering in JSONL or Postgres `audit_log` |
| Export client/regulator pack | `aai audit governance-pack acme --out pack.json` | Bundles air-gap compliance, model inventory, rule checksums, telemetry, and verified audit trail |
| Offboard & purge client | `aai client purge acme --yes` | Deletes `data/uploads/acme` + `data/outputs/acme` and logs destruction event |

---

## 6. Troubleshooting (Windows & macOS)

- **Windows PowerShell blocks `.\dev.ps1`:** Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that PowerShell window.
- **Windows Postgres `init.sh` fails on container start:** Ensure `.gitattributes` keeps `*.sh` as `LF` (`git add --renormalize .` if cloned before `.gitattributes` was present) and run `.\dev.ps1 down` + remove the Postgres volume before retrying `.\dev.ps1 up`.
- **Windows `pytest` fails in `AppData\Local\Temp` teardown:** Always run tests with `.\dev.ps1 test` (which isolates `--basetemp` inside `.pytest_cache\tmp`).
- **RLS integration tests show `2 skipped`:** Postgres is not running or `AAI_ADMIN_DATABASE_URL` is not exported in the shell. Run `.\dev.ps1 up` (Windows) or `make up` (macOS) and export `.env` before running integration tests.
- **Ollama not reachable from LiteLLM container:** Ensure Ollama is running on the host and listening so `host.docker.internal:11434` is reachable (on Windows/macOS Docker Desktop, this is automatic when Ollama runs on host).
