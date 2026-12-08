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


async def enrich_vapt_run_job(
    ctx: dict,
    client_id: str,
    actor: str,
    role: str,
    job_id: str,
    context: dict,
    raw_dicts: list[dict],
    stub: bool = False,
    scrub: bool = True,
    use_rag: bool = False,
) -> dict:
    from aai.agents.vapt.workbench import create_run, update_job_record
    from aai.core.tenancy import TenantContext
    from aai.schemas.vapt import RawFinding

    tctx = TenantContext(client_id=client_id, actor=actor, role=role)
    update_job_record(tctx, job_id, status="running")
    try:
        raw_findings = [RawFinding.model_validate(d) for d in raw_dicts]
        run = create_run(
            tctx,
            context,
            raw_findings,
            stub=stub,
            scrub=scrub,
            use_rag=use_rag,
            progress_cb=lambda n: update_job_record(tctx, job_id, processed_findings=n),
        )
        update_job_record(tctx, job_id, status="completed", processed_findings=len(raw_findings))
        return {"job_id": job_id, "engagement_id": run["engagement_id"], "status": "completed"}
    except Exception as e:
        update_job_record(tctx, job_id, status="failed", error=str(e)[:500])
        raise


async def vciso_digest_job(ctx: dict, client_id: str, reports_dir: str, out_path: str) -> dict:
    from aai.agents.vciso.workflows import build_vciso_digest, load_reports_from_dir, render_vciso_markdown

    reports = load_reports_from_dir(reports_dir)
    digest = build_vciso_digest(reports, client_id=client_id)
    render_vciso_markdown(digest, out_path)
    return {"client_id": client_id, "open": digest.total_open, "sla_breached": digest.sla_breached_count}


class WorkerSettings:
    functions = [ingest_scan_job, enrich_vapt_run_job, vciso_digest_job]
    redis_settings = _redis_settings()
