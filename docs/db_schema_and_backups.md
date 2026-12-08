# Staarken AAI — Database Schema, Persistence & Encrypted Backups

## 1. PostgreSQL Schema (`docker/postgres/init.sql`)

Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`) is enforced on `engagements`, `findings`, `corrections`, and `audit_log`. The application connects exclusively as non-owner role `aai_app`, and `tenant_conn(ctx)` sets `app.client_id` per transaction—failing closed (0 rows) if unset.

| Table | Purpose | Key Columns | Security Controls |
|---|---|---|---|
| `clients` | Registered tenants | `client_id` (PK), `name`, `created_at` | `SELECT`-only to `aai_app`; onboard via `admin_conn()` |
| `engagements` | Engagement metadata & scope | `engagement_id` (PK), `client_id` (FK), `title`, `test_type`, `payload` (JSONB) | `FORCE ROW LEVEL SECURITY` on `client_id` |
| `findings` | Normalized/approved VAPT findings | `(engagement_id, finding_id)` (PK), `client_id`, `status`, `payload`, `reviewer_approved` | `FORCE ROW LEVEL SECURITY` on `client_id` |
| `corrections` | Reviewer edits for golden flywheel | `id`, `client_id`, `finding_id`, `field`, `before`, `after`, `edited_by` | `SELECT, INSERT` only to `aai_app`; RLS enforced |
| `audit_log` | Tamper-evident hash-chained events | `id`, `ts`, `client_id`, `actor`, `action`, `resource`, `detail`, `prev_hash`, `row_hash` | `SELECT, INSERT` only (immutable); `pg_advisory_xact_lock` prevents chain forks |
| `rule_versions` | YAML rule provenance snapshots | `(rule_set, version)` (UNIQUE), `checksum`, `loaded_at` | Synced via `aai audit sync-rules` |
| `orchestrator_plans` | Multi-agent plan state & history | `plan_id` (PK), `client_id`, `status`, `payload`, `updated_at` | `FORCE ROW LEVEL SECURITY` on `client_id`; dual-mirrored with atomic local JSON |

## 2. Offline File Stores (`data/`)

- `data/uploads/` & `data/outputs/<client_id>/`: Tenant-scoped scan artifacts, runs (`runs/*.json`), async jobs (`jobs/*.json`), orchestrator plans (`orchestrator/*.json`), `corrections.jsonl`, and rendered `.docx`/`.xlsx`/`.pdf` deliverables.
- `data/intel/`: Air-gap imported `kev.json` and `epss.json`.
- `data/finding_library/`: Vetted YAML write-ups.

## 3. Backup, Encryption & Restoration (`scripts/backup_restore.py`)

Create a checksummed (and optionally passphrase-encrypted) offline backup archive containing `data/`, `configs/`, `templates/`, and optional PostgreSQL `pg_dump` SQL:

```bash
# Create backup
python scripts/backup_restore.py backup --out backups/aai_backup.zip --password-env AAI_BACKUP_KEY

# Restore to a clean staging directory & verify manifest SHA-256
python scripts/backup_restore.py restore backups/aai_backup.zip --target /path/to/restore --password-env AAI_BACKUP_KEY
```

All archives include `manifest.sha256` verified automatically before extraction, preventing path traversal and detecting archive corruption or tampering.
