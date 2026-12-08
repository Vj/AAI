"""aai command line. Try:  aai llm ping | aai vapt ingest scan.xml | aai vapt run scan.xml -e engagement.json --stub"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

app = typer.Typer(no_args_is_help=True, help="Staarken AAI")
vapt = typer.Typer(no_args_is_help=True, help="VAPT report pipeline")
llm_app = typer.Typer(no_args_is_help=True)
intel = typer.Typer(no_args_is_help=True)
audit = typer.Typer(no_args_is_help=True)
client_app = typer.Typer(no_args_is_help=True, help="Client lifecycle utilities")
app.add_typer(vapt, name="vapt")
app.add_typer(llm_app, name="llm")
app.add_typer(intel, name="intel")
app.add_typer(audit, name="audit")
app.add_typer(client_app, name="client")
console = Console()


@llm_app.command("ping")
def llm_ping(tier: str = "fast"):
    """Smoke-test the LiteLLM proxy -> Ollama chain."""
    from aai.core.llm import get_llm
    console.print(get_llm().chat(tier, "Reply with the single word OK.", "ping"))


@vapt.command("ingest")
def vapt_ingest(scan: Path, no_dedupe: bool = False, correlate: bool = False):
    """Parse a scan file (Burp XML / SARIF / Nessus / Nmap / ZAP / APK) and show normalised findings."""
    from aai.ingestion.router import ingest
    found = ingest(scan, do_dedupe=not no_dedupe, correlate=correlate)
    t = Table("Title", "CWE", "Tool sev.", "Assets")
    for f in found:
        t.add_row(f.title, ",".join(f.cwe or []), f.tool_severity or "", str(len(f.assets)))
    console.print(t)


@vapt.command("render")
def vapt_render(report_json: Path, out: Path, force: bool = False):
    """Render an already-approved Report JSON to .docx."""
    from aai.rendering.vapt_docx import ReleaseBlocked, render_docx
    from aai.schemas.vapt import Report
    try:
        render_docx(Report.model_validate_json(report_json.read_text(encoding="utf-8")), out, force=force)
    except ReleaseBlocked as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from e
    console.print(f"[green]wrote {out}[/green]")


@vapt.command("run")
def vapt_run(
    scan: Path,
    engagement: Annotated[Path, typer.Option(..., "--engagement", "-e")],
    client_id: Annotated[str, typer.Option("", "--client-id")] = "",
    out: Path = Path("data/outputs/report.docx"),
    stub: Annotated[bool, typer.Option(help="Use offline StubLLM (no model)")] = False,
    correlate: Annotated[bool, typer.Option("--correlate", help="Correlate overlapping findings across tools")] = False,
    no_scrub: Annotated[bool, typer.Option("--no-scrub", help="Keep raw secrets inside evidence (not recommended)")] = False,
    persist: Annotated[bool, typer.Option("--persist", help="Persist engagement and findings to Postgres")] = False,
):
    """Scan -> enrich -> human review -> report.docx. `engagement` is a JSON with client/engagement/scope."""
    from langgraph.types import Command

    from aai.agents.vapt.graph import Deps, build_graph
    from aai.agents.vapt.library import FindingLibrary
    from aai.core.llm import StubLLM, get_llm
    from aai.core.tenancy import TenantContext
    from aai.ingestion.router import ingest
    from aai.rendering.vapt_docx import render_docx
    from aai.schemas.vapt import Report

    context = json.loads(engagement.read_text(encoding="utf-8"))
    ctx = TenantContext(client_id=client_id or context["client"]["name"].lower().replace(" ", "-"))
    deps = Deps(
        llm=StubLLM() if stub else get_llm(),
        library=FindingLibrary.load(),
        ctx=ctx,
        scrub_evidence=not no_scrub,
        persist=persist,
    )
    graph = build_graph(deps)
    cfg = {"configurable": {"thread_id": context["engagement"]["id"]}}

    raw = [f.model_dump(mode="json") for f in ingest(scan, correlate=correlate)]
    res = graph.invoke({"raw": raw, "context": context}, cfg)
    intr = res.get("__interrupt__")
    if not intr:
        raise typer.Exit("Graph finished without a review gate. Unexpected.")

    payload = intr[0].value
    t = Table("ID", "Severity", "Title", "Needs review", "Notes")
    for f in payload["findings"]:
        t.add_row(f["id"], f["severity"], f["title"], "YES" if f["needs_review"] else "", "; ".join(f["notes"]))
    console.print(t)
    reviewer = typer.prompt("Reviewer name")
    approved = [f["id"] for f in payload["findings"]
                if typer.confirm(f"Approve {f['id']} ({f['severity']}): {f['title']}?", default=not f["needs_review"])]
    res = graph.invoke(Command(resume={"reviewer": reviewer, "approved_ids": approved}), cfg)
    report = Report.model_validate(res["report"])
    Path(out.parent).mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    render_docx(report, out)
    console.print(f"[green]wrote {out} (+ .json)[/green]")


@vapt.command("retest")
def vapt_retest(
    baseline_json: Path,
    scan: Path,
    out: Path = Path("data/outputs/retest_report.docx"),
    stub: Annotated[bool, typer.Option(help="Use offline StubLLM (no model)")] = False,
    correlate: Annotated[bool, typer.Option("--correlate")] = False,
):
    """Compare a new scan against an approved baseline Report JSON and prepare a retest report."""
    from aai.agents.vapt.enrich import enrich_finding
    from aai.agents.vapt.library import FindingLibrary
    from aai.agents.vapt.retest import diff_retest, next_finding_number
    from aai.agents.vapt.summary import build_summary
    from aai.core.llm import StubLLM, get_llm
    from aai.core.redaction import scrub_raw_evidence
    from aai.ingestion.router import ingest
    from aai.rendering.vapt_docx import render_docx
    from aai.schemas.vapt import SEVERITY_ORDER, Finding, Report, ThreatIntel
    from aai.scoring.intel import lookup_cve_intel

    baseline = Report.model_validate_json(baseline_json.read_text(encoding="utf-8"))
    new_scan = [scrub_raw_evidence(f) for f in ingest(scan, correlate=correlate)]
    diff = diff_retest(baseline, new_scan)
    llm = StubLLM() if stub else get_llm()
    lib = FindingLibrary.load()

    carried = [*diff.matched_open, *diff.candidate_fixed]
    next_num = next_finding_number(carried)
    added: list[Finding] = []
    for raw in diff.new_findings:
        fields, _ = enrich_finding(raw, lib.match(raw), llm)
        intel_items = [ThreatIntel.model_validate(x) for x in lookup_cve_intel(raw.cve)]
        added.append(Finding(id="TMP", raw=raw, enriched=fields, intel=intel_items))
    added.sort(key=lambda f: (SEVERITY_ORDER[f.cvss.severity], -f.cvss.score, f.title))
    for offset, f in enumerate(added):
        f.id = f"VAPT-{next_num + offset:03d}"

    all_findings = carried + added
    t = Table("ID", "Status", "Severity", "Title", "Retest Notes")
    for f in all_findings:
        t.add_row(f.id, f.status.value, f.severity, f.title, f.retest_notes or "New finding")
    console.print(t)

    reviewer = typer.prompt("Reviewer name")
    for f in all_findings:
        f.reviewer_approved = typer.confirm(
            f"Approve {f.id} [{f.status.value}] ({f.severity}): {f.title}?",
            default=not f.enriched.needs_human_review,
        )
        if f.reviewer_approved:
            f.enriched.needs_human_review = False

    eng = baseline.engagement.model_copy(update={"is_retest": True, "reviewer_name": reviewer})
    report = baseline.model_copy(update={"engagement": eng, "findings": all_findings})
    report.executive_summary = build_summary(report, llm)
    Path(out.parent).mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
    render_docx(report, out)
    console.print(f"[green]wrote {out} (+ .json)[/green]")


@intel.command("kev-refresh")
def kev_refresh(online: Annotated[bool, typer.Option("--online", help="Allow outbound HTTPS on staging host")] = False):
    """Download the CISA KEV catalogue to data/intel/ (requires --online when AAI_OFFLINE=true)."""
    from aai.scoring.intel import refresh_kev
    try:
        console.print(f"KEV entries: {refresh_kev(force_online=online)}")
    except RuntimeError as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from e


@intel.command("import")
def intel_import(path: Path):
    """Import offline KEV JSON, EPSS CSV/JSON, or a .zip/.tar.gz intel bundle."""
    from aai.scoring.intel import import_bundle, import_epss_file, import_kev_file
    lname = path.name.lower()
    if path.is_dir() or lname.endswith((".zip", ".tar.gz", ".tgz")):
        res = import_bundle(path)
        console.print(f"[green]Imported bundle: {res}[/green]")
    elif "kev" in lname and lname.endswith(".json"):
        console.print(f"[green]Imported KEV entries: {import_kev_file(path)}[/green]")
    elif lname.endswith((".csv", ".csv.gz", ".json")):
        console.print(f"[green]Imported EPSS entries: {import_epss_file(path)}[/green]")
    else:
        console.print(f"[red]Unrecognised intel file: {path.name}[/red]")
        raise typer.Exit(1)


@intel.command("lookup")
def intel_lookup(cve: str):
    """Check a CVE against the local offline KEV + EPSS cache."""
    from aai.scoring.intel import lookup_cve_intel
    console.print_json(data=lookup_cve_intel([cve])[0])


@audit.command("verify")
def audit_verify(path: Path = Path("data/outputs/audit.jsonl"), client_id: str = ""):
    """Check the hash chain of the JSONL (or Postgres when --client-id is passed) audit log."""
    from aai.core.audit import verify_jsonl, verify_postgres
    from aai.core.tenancy import TenantContext

    ok = verify_postgres(TenantContext(client_id=client_id)) if client_id else verify_jsonl(path)
    console.print("[green]chain intact[/green]" if ok else "[red]CHAIN BROKEN[/red]")
    raise typer.Exit(0 if ok else 1)


@audit.command("export")
def audit_export(
    client_id: str,
    out: Path = Path("data/outputs/audit_bundle.json"),
    postgres: Annotated[bool, typer.Option("--postgres", help="Export from Postgres audit_log")] = False,
):
    """Export a tamper-checked audit bundle for ISO 27001 / client evidence."""
    from aai.core.audit import export_audit_bundle
    from aai.core.tenancy import TenantContext

    bundle = export_audit_bundle(TenantContext(client_id=client_id), out, use_postgres=postgres)
    status = "[green]intact[/green]" if bundle["chain_intact"] else "[red]BROKEN[/red]"
    console.print(f"Exported {bundle['event_count']} events to {out} (chain: {status})")


@client_app.command("purge")
def client_purge(
    client_id: str,
    yes: Annotated[bool, typer.Option("--yes", help="Confirm permanent deletion of client uploads/outputs")] = False,
):
    """Purge client upload/output directories under data/ and log a destruction event."""
    import shutil

    from aai.core.audit import log_event
    from aai.core.config import get_settings
    from aai.core.tenancy import TenantContext

    if not yes:
        raise typer.Exit("Pass --yes to confirm permanent client artifact removal.")
    ctx = TenantContext(client_id=client_id, actor="cli-purge").require()
    s = get_settings()
    removed: list[str] = []
    for sub in ("uploads", "outputs"):
        target = s.data_dir / sub / client_id
        if target.exists():
            shutil.rmtree(target)
            removed.append(str(target))
    log_event(ctx, "client.purge", resource=client_id, detail={"removed_dirs": removed})
    console.print(f"[green]Purged {len(removed)} directories for {client_id}[/green]")


if __name__ == "__main__":
    app()
