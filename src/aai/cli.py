"""aai command line. Try:  aai llm ping | aai vapt ingest scan.xml | aai vapt run scan.xml -e engagement.json --stub"""
from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

app = typer.Typer(no_args_is_help=True, help="Staarken AAI")
vapt = typer.Typer(no_args_is_help=True, help="VAPT report pipeline")
llm_app = typer.Typer(no_args_is_help=True)
intel = typer.Typer(no_args_is_help=True)
audit = typer.Typer(no_args_is_help=True)
app.add_typer(vapt, name="vapt")
app.add_typer(llm_app, name="llm")
app.add_typer(intel, name="intel")
app.add_typer(audit, name="audit")
console = Console()


@llm_app.command("ping")
def llm_ping(tier: str = "fast"):
    """Smoke-test the LiteLLM proxy -> Ollama chain."""
    from aai.core.llm import get_llm
    console.print(get_llm().chat(tier, "Reply with the single word OK.", "ping"))


@vapt.command("ingest")
def vapt_ingest(scan: Path, no_dedupe: bool = False):
    """Parse a scan file (Burp XML / SARIF) and show normalised findings."""
    from aai.ingestion.router import ingest
    found = ingest(scan, do_dedupe=not no_dedupe)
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
        render_docx(Report.model_validate_json(report_json.read_text()), out, force=force)
    except ReleaseBlocked as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from e
    console.print(f"[green]wrote {out}[/green]")


@vapt.command("run")
def vapt_run(scan: Path, engagement: Path = typer.Option(..., "--engagement", "-e"),
             client_id: str = typer.Option("", "--client-id"), out: Path = Path("data/outputs/report.docx"),
             stub: bool = typer.Option(False, help="Use offline StubLLM (no model)")):
    """Scan -> enrich -> human review -> report.docx. `engagement` is a JSON with client/engagement/scope."""
    from langgraph.types import Command

    from aai.agents.vapt.graph import Deps, build_graph
    from aai.agents.vapt.library import FindingLibrary
    from aai.core.llm import StubLLM, get_llm
    from aai.core.tenancy import TenantContext
    from aai.ingestion.router import ingest
    from aai.rendering.vapt_docx import render_docx
    from aai.schemas.vapt import Report

    context = json.loads(engagement.read_text())
    ctx = TenantContext(client_id=client_id or context["client"]["name"].lower().replace(" ", "-"))
    deps = Deps(llm=StubLLM() if stub else get_llm(), library=FindingLibrary.load(), ctx=ctx)
    graph = build_graph(deps)
    cfg = {"configurable": {"thread_id": context["engagement"]["id"]}}

    raw = [f.model_dump(mode="json") for f in ingest(scan)]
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
    (out.with_suffix(".json")).write_text(report.model_dump_json(indent=2))
    render_docx(report, out)
    console.print(f"[green]wrote {out} (+ .json)[/green]")


@intel.command("kev-refresh")
def kev_refresh():
    """Download the CISA KEV catalogue to data/intel/ (needs internet)."""
    from aai.scoring.intel import refresh_kev
    console.print(f"KEV entries: {refresh_kev()}")


@audit.command("verify")
def audit_verify(path: Path = Path("data/outputs/audit.jsonl")):
    """Check the hash chain of the JSONL audit log."""
    from aai.core.audit import verify_jsonl
    ok = verify_jsonl(path)
    console.print("[green]chain intact[/green]" if ok else "[red]CHAIN BROKEN[/red]")
    raise typer.Exit(0 if ok else 1)


if __name__ == "__main__":
    app()
