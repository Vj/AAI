from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse

from aai.agents.vapt.workbench import (
    FindingPatch,
    approve_run,
    create_job_record,
    create_run,
    list_runs,
    load_job_record,
    load_run,
    patch_finding,
)
from aai.api.deps import get_tenant, require_roles
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.tenancy import TenantContext
from aai.ingestion.router import ingest
from aai.rendering.vapt_docx import ReleaseBlocked, render_docx
from aai.schemas.vapt import Report

router = APIRouter(prefix="/vapt", tags=["vapt"])
MAX_UPLOAD = 50 * 1024 * 1024
_ALLOWED_EXT = {".xml", ".nessus", ".json", ".sarif", ".jsonl", ".ndjson", ".yaml", ".yml"}

_WORKBENCH_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Staarken AAI Reviewer Workbench</title>
<style>
body{font-family:system-ui,Segoe UI,sans-serif;max-width:980px;margin:24px auto;padding:0 16px;background:#f7f9fc;color:#1b2638}
h1{color:#1f3a5f}.card{background:#fff;border:1px solid #d7dee8;border-radius:8px;padding:16px;margin:12px 0}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}input,textarea{width:100%;padding:6px;border:1px solid #c3ccd8;border-radius:4px;font:inherit}
button{background:#1f3a5f;color:#fff;border:0;padding:8px 14px;border-radius:4px;cursor:pointer}
.badge{padding:2px 8px;border-radius:4px;color:#fff;font-size:12px;font-weight:600}
</style></head><body>
<h1>Staarken AAI - Offline VAPT Reviewer Workbench</h1>
<div class="card"><div class="row">
<input id="tok" placeholder="Bearer token" style="flex:1">
<input id="eid" placeholder="Engagement ID (e.g. ENG-2026-014)" style="flex:1">
<button onclick="loadRun()">Load Run</button>
<button onclick="approveRun()">Approve &amp; Finalize</button>
</div><p id="msg"></p></div>
<div id="list"></div>
<script>
const hdr=()=>({'Authorization':'Bearer '+document.getElementById('tok').value,'Content-Type':'application/json'});
async function loadRun(){
  const eid=document.getElementById('eid').value;
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid),{headers:hdr()});
  const d=await r.json();
  if(!r.ok){document.getElementById('msg').textContent=d.detail||'Error';return;}
  const root=document.getElementById('list'); root.innerHTML='';
  d.findings.forEach(f=>{
    const el=document.createElement('div'); el.className='card';
    el.innerHTML=`<h3>${f.id}: ${f.title} <span class="badge" style="background:#${f.severity_color}">${f.severity} (${f.cvss.score})</span></h3>
    <label>CVSS Vector<input id="cv-${f.id}" value="${f.enriched.cvss_vector}"></label>
    <label>Description<textarea id="ds-${f.id}" rows="3">${f.enriched.description}</textarea></label>
    <label>Remediation<textarea id="rm-${f.id}" rows="3">${f.enriched.remediation}</textarea></label>
    <div class="row" style="margin-top:8px">
      <button onclick="saveFinding('${f.id}',true)">Save &amp; Approve</button>
      <button onclick="saveFinding('${f.id}',false)">Save Draft</button>
    </div>`;
    root.appendChild(el);
  });
}
async function saveFinding(fid,approved){
  const eid=document.getElementById('eid').value;
  const body={cvss_vector:document.getElementById('cv-'+fid).value,description:document.getElementById('ds-'+fid).value,remediation:document.getElementById('rm-'+fid).value,reviewer_approved:approved};
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid)+'/findings/'+encodeURIComponent(fid),{method:'PATCH',headers:hdr(),body:JSON.stringify(body)});
  const d=await r.json();
  document.getElementById('msg').textContent=r.ok?`Saved ${fid} (approved=${d.reviewer_approved})`:(d.detail||'Error');
}
async function approveRun(){
  const eid=document.getElementById('eid').value;
  const r=await fetch('/vapt/runs/'+encodeURIComponent(eid)+'/approve',{method:'POST',headers:hdr()});
  const d=await r.json();
  document.getElementById('msg').textContent=r.ok?`Approved ${eid}; ready to download /vapt/runs/${eid}/docx`:(d.detail||'Blocked');
}
</script></body></html>"""


def _ingest_upload(data: bytes, filename: str, correlate: bool) -> list:
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "File too large")
    suffix = Path(filename or "scan").suffix.lower()
    if suffix not in _ALLOWED_EXT:
        raise HTTPException(415, "Unsupported file type")
    tmp = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
    tmp_path = Path(tmp.name)
    try:
        try:
            tmp.write(data)
        finally:
            tmp.close()
        try:
            return ingest(tmp_path, correlate=correlate)
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
    finally:
        tmp_path.unlink(missing_ok=True)


@router.get("/ui", response_class=HTMLResponse)
def workbench_ui():
    """Self-contained offline HTML workbench (zero external CDN assets)."""
    return HTMLResponse(_WORKBENCH_HTML)


@router.post("/ingest")
async def ingest_scan(
    file: Annotated[UploadFile, File(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    correlate: bool = False,
    scrub: bool = True,
):
    data = await file.read()
    found = _ingest_upload(data, file.filename or "scan", correlate=correlate)
    if scrub:
        from aai.core.redaction import scrub_raw_evidence

        found = [scrub_raw_evidence(f) for f in found]
    log_event(ctx, "vapt.ingest", file.filename or "", {"findings": len(found), "correlate": correlate})
    return {"findings": [f.model_dump(mode="json") for f in found]}


@router.get("/runs")
def api_list_runs(ctx: Annotated[TenantContext, Depends(get_tenant)]):
    return {"engagement_ids": list_runs(ctx)}


@router.post("/runs")
async def api_create_run(
    file: Annotated[UploadFile, File(...)],
    engagement_json: Annotated[str, Form(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    correlate: bool = False,
    scrub: bool = True,
    stub: bool = False,
    use_rag: bool = False,
):
    data = await file.read()
    found = _ingest_upload(data, file.filename or "scan", correlate=correlate)
    try:
        context = json.loads(engagement_json)
    except json.JSONDecodeError as e:
        raise HTTPException(422, f"Invalid engagement_json: {e}") from e
    run = create_run(ctx, context, found, stub=stub, scrub=scrub, use_rag=use_rag)
    return {"engagement_id": run["engagement_id"], "findings": run["findings"], "notes": run["notes"]}


@router.post("/runs/async", status_code=202)
async def api_create_run_async(
    background_tasks: BackgroundTasks,
    file: Annotated[UploadFile, File(...)],
    engagement_json: Annotated[str, Form(...)],
    ctx: Annotated[TenantContext, Depends(get_tenant)],
    correlate: bool = False,
    scrub: bool = True,
    stub: bool = False,
    use_rag: bool = False,
    prefer_arq: bool = False,
):
    from aai.workers.tasks import enrich_vapt_run_job

    data = await file.read()
    found = _ingest_upload(data, file.filename or "scan", correlate=correlate)
    try:
        context = json.loads(engagement_json)
    except json.JSONDecodeError as e:
        raise HTTPException(422, f"Invalid engagement_json: {e}") from e
    raw_dicts = [f.model_dump(mode="json") for f in found]
    eng_id = context["engagement"]["id"]
    job = create_job_record(ctx, eng_id, total_findings=len(raw_dicts))

    enqueued_arq = False
    if prefer_arq:
        try:
            from arq import create_pool

            from aai.workers.tasks import WorkerSettings

            if WorkerSettings.redis_settings is not None:
                pool = await create_pool(WorkerSettings.redis_settings)
                try:
                    await pool.enqueue_job(
                        "enrich_vapt_run_job",
                        ctx.client_id,
                        ctx.actor,
                        ctx.role,
                        job["job_id"],
                        context,
                        raw_dicts,
                        stub,
                        scrub,
                        use_rag,
                    )
                    enqueued_arq = True
                finally:
                    await pool.aclose()
        except Exception:
            enqueued_arq = False

    if not enqueued_arq:
        background_tasks.add_task(
            enrich_vapt_run_job,
            {},
            ctx.client_id,
            ctx.actor,
            ctx.role,
            job["job_id"],
            context,
            raw_dicts,
            stub,
            scrub,
            use_rag,
        )
    return {**job, "queue": "arq" if enqueued_arq else "local-background"}


@router.get("/jobs/{job_id}")
def api_get_job(job_id: str, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    try:
        return load_job_record(ctx, job_id)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e


@router.get("/runs/{engagement_id}")
def api_get_run(engagement_id: str, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    try:
        return load_run(ctx, engagement_id)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e


@router.patch("/runs/{engagement_id}/findings/{finding_id}")
def api_patch_finding(
    engagement_id: str,
    finding_id: str,
    patch: FindingPatch,
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    persist_db: bool = False,
):
    try:
        return patch_finding(ctx, engagement_id, finding_id, patch, persist_db=persist_db)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    except (KeyError, ValueError) as e:
        raise HTTPException(422, str(e)) from e


@router.post("/runs/{engagement_id}/approve")
def api_approve_run(
    engagement_id: str,
    ctx: Annotated[TenantContext, Depends(require_roles("reviewer", "admin"))],
    reviewer: str | None = None,
    stub: bool = False,
    persist_db: bool = False,
):
    try:
        report = approve_run(ctx, engagement_id, reviewer=reviewer, stub=stub, persist_db=persist_db)
        return report.model_dump(mode="json")
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    except ValueError as e:
        raise HTTPException(409, str(e)) from e


@router.get("/runs/{engagement_id}/docx")
def api_download_docx(
    engagement_id: str,
    ctx: Annotated[TenantContext, Depends(get_tenant)],
):
    try:
        run = load_run(ctx, engagement_id)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e)) from e
    if not run.get("report"):
        raise HTTPException(409, "Engagement run is not approved yet")
    report = Report.model_validate(run["report"])
    out_path = get_settings().data_dir / "outputs" / ctx.client_id / f"{engagement_id}.docx"
    try:
        render_docx(report, out_path)
    except ReleaseBlocked as e:
        raise HTTPException(409, str(e)) from e
    return FileResponse(
        path=str(out_path),
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        filename=f"{engagement_id}.docx",
    )


@router.get("/intel/{cve}")
def intel_lookup(cve: str, ctx: Annotated[TenantContext, Depends(get_tenant)]):
    from aai.scoring.intel import lookup_cve_intel

    ctx.require()
    return lookup_cve_intel([cve])[0]
