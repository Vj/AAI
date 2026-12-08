# Runbook

First time: `cp .env.example .env` (change every password) -> `make install` -> `make up` -> `make pull-models` -> `make ping`.

Daily (offline default `AAI_OFFLINE=true`): `make test`, then `aai vapt run scan.xml -e engagement.json` (add `--stub` to run without a model, `--correlate` to merge cross-tool findings, or `aai vapt retest baseline.json scan.xml` for retests).

Offline threat intel: download KEV/EPSS on an internet staging PC, pack with `manifest.sha256`, and run `aai intel import intel_bundle.zip` (or `aai intel kev-refresh --online` on a staging host).

Audit & data lifecycle: `aai audit verify` (or `--client-id <id>` for Postgres), `aai audit export <client_id>`, `aai client purge <client_id> --yes`.

Model swap: edit docker/litellm/config.yaml, `docker compose restart litellm`. Run `make eval` before and after.

If RLS tests are skipped, Postgres isn't up or AAI_ADMIN_DATABASE_URL isn't exported: `set -a; . ./.env; set +a`.
