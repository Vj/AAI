# Runbook

First time: `cp .env.example .env` (change every password) -> `make install` -> `make up` -> `make pull-models` -> `make ping`.

Daily: `make test`, then `aai vapt run scan.xml -e engagement.json` (add `--stub` to run without a model).

Model swap: edit docker/litellm/config.yaml, `docker compose restart litellm`. Run `make eval` before and after.

If RLS tests are skipped, Postgres isn't up or AAI_ADMIN_DATABASE_URL isn't exported: `set -a; . ./.env; set +a`.
