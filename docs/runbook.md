# Runbook

First time: `cp .env.example .env` (change every password) -> `make install` -> `make up` -> `make pull-models` -> `make ping`.

Daily (offline default `AAI_OFFLINE=true`): `make test`, then:
- Unified Offline Portal: `make serve` (macOS) or `.\dev.ps1 serve` (Windows) -> open `http://127.0.0.1:8000/portal`
- Phase 1 (VAPT): `aai vapt run scan.xml -e engagement.json` (or `--stub`, `--correlate`, `--rag`, `aai vapt retest baseline.json scan.xml`, `aai vapt render report.json out.docx --pdf --logo logo.png`, `aai vapt export report.json`)
- Knowledge Base (Qdrant RAG): `aai kb index docs/ --client-id acme --domain vapt` and `aai kb search "SQLi" --client-id acme`
- Phase 2 (Contracts): `aai contracts review agreement.pdf` or `aai contracts review agreement.docx --out redlined.docx`
- Phase 3 (Compliance & Cloud): `aai cloud ingest prowler.json` and `aai compliance assess evidence.json --cloud prowler.json --out matrix.xlsx`
- Phase 4 & CERT-In 6h: `aai redteam report ops.json --out report.md`, `aai vciso digest data/outputs/acme --client-id acme`, and `aai incident draft alert.log --client-name Acme --out certin.md`

Offline threat intel: download KEV/EPSS on an internet staging PC, pack with `manifest.sha256`, and run `aai intel import intel_bundle.zip` (or `aai intel kev-refresh --online` on a staging host).

Audit & data lifecycle: `aai audit verify` (or `--client-id <id>` for Postgres), `aai audit export <client_id>`, `aai audit governance-pack <client_id>`, `aai client purge <client_id> --yes`.

LLM Ops & Governance: `aai llm governance`, `aai eval run [--live] [--compare baseline.json]`, `aai vapt corrections --client-id <id>`, `aai vapt promote <eng_id> <finding_id> --client-id <id> --slug <slug>`.

Model swap: edit docker/litellm/config.yaml, `docker compose restart litellm`. Run `aai eval run` before and `--compare` after.

If RLS tests are skipped, Postgres isn't up or AAI_ADMIN_DATABASE_URL isn't exported: `set -a; . ./.env; set +a`.
