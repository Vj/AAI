"""Background jobs (ARQ + Redis). Add heavy work here: batch vectorisation, big scan parsing, rendering.
Run with:  arq aai.workers.tasks.WorkerSettings   (needs the `workers` extra)."""

from __future__ import annotations

from aai.core.config import get_settings


def _redis_settings():
    try:
        from arq.connections import RedisSettings
    except ImportError:
        return None
    return RedisSettings.from_dsn(get_settings().redis_url)


async def ingest_scan_job(ctx: dict, path: str, correlate: bool = False) -> int:
    from aai.ingestion.router import ingest

    return len(ingest(path, correlate=correlate))


async def vciso_digest_job(ctx: dict, client_id: str, reports_dir: str, out_path: str) -> dict:
    from aai.agents.vciso.workflows import build_vciso_digest, load_reports_from_dir, render_vciso_markdown

    reports = load_reports_from_dir(reports_dir)
    digest = build_vciso_digest(reports, client_id=client_id)
    render_vciso_markdown(digest, out_path)
    return {"client_id": client_id, "open": digest.total_open, "sla_breached": digest.sla_breached_count}


class WorkerSettings:
    functions = [ingest_scan_job, vciso_digest_job]
    redis_settings = _redis_settings()
