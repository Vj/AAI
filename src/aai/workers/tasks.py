"""Background jobs (ARQ + Redis). Add heavy work here: batch vectorisation, big scan parsing, rendering.
Run with:  arq aai.workers.tasks.WorkerSettings   (needs the `workers` extra)."""
from __future__ import annotations


async def ingest_scan_job(ctx: dict, path: str) -> int:
    from aai.ingestion.router import ingest
    return len(ingest(path))


class WorkerSettings:
    functions = [ingest_scan_job]
