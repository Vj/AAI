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


class WorkerSettings:
    functions = [ingest_scan_job]
    redis_settings = _redis_settings()
