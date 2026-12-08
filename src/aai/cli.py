"""aai command line. Try:  aai llm ping | aai vapt ingest scan.xml | aai vapt run scan.xml -e engagement.json --stub"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

app = typer.Typer(no_args_is_help=True, help="Staarken AAI")
vapt = typer.Typer(no_args_is_help=True, help="Phase 1: VAPT report pipeline")
contracts_app = typer.Typer(no_args_is_help=True, help="Phase 2: Contract review & redlines")
compliance_app = typer.Typer(no_args_is_help=True, help="Phase 3: Compliance crosswalk")
cloud_app = typer.Typer(no_args_is_help=True, help="Phase 3: Read-only cloud/IaC ingestion")
redteam_app = typer.Typer(no_args_is_help=True, help="Phase 4: Red team reporting")
vciso_app = typer.Typer(no_args_is_help=True, help="Phase 4: vCISO posture & risk register")
kb_app = typer.Typer(no_args_is_help=True, help="Knowledge base indexing & tenant-scoped RAG search")
docs_app = typer.Typer(no_args_is_help=True, help="Unified Document Intelligence (extract & diff)")
incident_app = typer.Typer(no_args_is_help=True, help="CERT-In 6-hour incident triage & drafter")
llm_app = typer.Typer(no_args_is_help=True)
eval_app = typer.Typer(no_args_is_help=True, help="LLM Ops: offline golden-set evaluation & regression gates")
intel = typer.Typer(no_args_is_help=True)
audit = typer.Typer(no_args_is_help=True)
client_app = typer.Typer(no_args_is_help=True, help="Client lifecycle utilities")
app.add_typer(vapt, name="vapt")
app.add_typer(contracts_app, name="contracts")
app.add_typer(compliance_app, name="compliance")
app.add_typer(cloud_app, name="cloud")
app.add_typer(redteam_app, name="redteam")
app.add_typer(vciso_app, name="vciso")
app.add_typer(kb_app, name="kb")
app.add_typer(docs_app, name="docs")
app.add_typer(incident_app, name="incident")
app.add_typer(llm_app, name="llm")
app.add_typer(eval_app, name="eval")
app.add_typer(intel, name="intel")
app.add_typer(audit, name="audit")
app.add_typer(client_app, name="client")
console = Console()


@llm_app.command("ping")
def llm_ping(tier: str = "fast"):
    """Smoke-test the LiteLLM proxy -> Ollama chain."""
    from aai.core.llm import get_llm

    console.print(get_llm().chat(tier, "Reply with the single word OK.", "ping"))


@llm_app.command("governance")
def llm_governance(
    verify_network: Annotated[
        bool, typer.Option("--verify-network", help="Run active socket/Docker/proxy network isolation audit")
    ] = False,
):
    """Verify offline air-gap posture, model tiers, rule checksums, and LLM telemetry."""
    from aai.core.governance import (
        collect_model_inventory,
        collect_rule_manifest,
        verify_airgap_compliance,
        verify_network_isolation,
    )
    from aai.core.llm import summarize_llm_telemetry

    airgap = verify_network_isolation(probe_external=True) if verify_network else verify_airgap_compliance()
    compliant = airgap["isolated"] if verify_network else airgap["compliant"]
    inv = collect_model_inventory()
    rules = collect_rule_manifest()
    telem = summarize_llm_telemetry()

    status = "[green]COMPLIANT[/green]" if compliant else "[red]NON-COMPLIANT[/red]"
    endpoint_label = (
        "socket+docker+airgap"
        if verify_network
        else f"endpoint: {airgap['llm_base_url']} [{airgap['llm_endpoint_reason']}]"
    )
    console.print(f"Air-gap posture: {status} ({endpoint_label})")
    for issue in airgap["issues"]:
        console.print(f"  [yellow]- {issue}[/yellow]")

    t = Table("Tier", "Backend Model", "API Base", "Temp")
    for tier in inv["tiers"]:
        t.add_row(
            tier["tier"],
            str(tier.get("backend_model") or ""),
            str(tier.get("api_base") or ""),
            str(tier.get("temperature")),
        )
    console.print(t)
    console.print(
        f"Rules tracked: {len(rules['rules'])} | Prompts tracked: {len(rules['prompts'])} | Unverified legal: {len(rules['unverified_legal_rules'])}"
    )
    console.print(
        f"Telemetry calls: {telem['total_calls']} (failures={telem['failure_count']}, retries={telem['retry_total']}, p95={telem['p95_latency_ms']}ms)"
    )
    if not compliant:
        raise typer.Exit(1)


@llm_app.command("rollback")
def llm_rollback(
    tier: str,
    target_model: str,
    client_id: Annotated[str, typer.Option("--client-id")] = "default",
):
    """Snapshot configs/models.yaml and switch a tier's model with audit trail."""
    from aai.core.governance import rollback_model_tier
    from aai.core.tenancy import TenantContext

    res = rollback_model_tier(
        tier, target_model, ctx=TenantContext(client_id=client_id, actor="cli-admin", role="admin")
    )
    console.print_json(data=res)


@llm_app.command("benchmark")
def llm_benchmark(
    live: Annotated[bool, typer.Option("--live")] = False,
    all_agents: Annotated[
        bool, typer.Option("--all-agents", help="Also benchmark all 7 agents + security gates")
    ] = False,
):
    """Benchmark model tiers (and optionally all 7 agents) and hardware headroom."""
    from aai.core.benchmark import benchmark_models

    console.print_json(data=benchmark_models(live=live, all_agents=all_agents))


@eval_app.command("run")
def eval_run(
    live: Annotated[
        bool, typer.Option("--live", help="Run against local LiteLLM/Ollama instead of StubLLM")
    ] = False,
    tag: Annotated[str, typer.Option("--tag", help="Model tag for eval provenance")] = "",
    compare: Annotated[
        Path | None, typer.Option("--compare", help="Baseline eval JSON/JSONL to gate against")
    ] = None,
    all_agents: Annotated[
        bool, typer.Option("--all-agents", help="Run golden & security checks across all 7 agents")
    ] = False,
    no_security: Annotated[
        bool, typer.Option("--no-security", help="Skip negative security gates when running --all-agents")
    ] = False,
):
    """Run golden-set evaluation and optionally check for regressions against a baseline run."""
    from aai.core.eval_ops import compare_eval_runs, run_all_agent_evals, run_golden_suite

    rep, path = (
        run_all_agent_evals(live=live, tag=tag, include_security=not no_security)
        if all_agents
        else run_golden_suite(live=live, tag=tag)
    )
    for r in rep["results"]:
        prefix = f"[{r['agent']}] " if "agent" in r else ""
        console.print(("[green]PASS[/green] " if r["pass"] else "[red]FAIL[/red] ") + prefix + r["case"])
    console.print(f"{rep['passed']}/{rep['total']} passed -> {path}")
    ok = rep["passed"] == rep["total"]
    if compare is not None:
        cmp_res = compare_eval_runs(compare, path)
        console.print(
            f"Regression gate: gate_passed={cmp_res['gate_passed']} regressions={cmp_res['regressions']}"
        )
        ok = ok and cmp_res["gate_passed"]
    raise typer.Exit(0 if ok else 1)


@eval_app.command("compare")
def eval_compare(baseline: Path, candidate: Path):
    """Compare two saved eval runs for regressions."""
    from aai.core.eval_ops import compare_eval_runs

    res = compare_eval_runs(baseline, candidate)
    console.print_json(data=res)
    raise typer.Exit(0 if res["gate_passed"] else 1)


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
def vapt_render(
    report_json: Path,
    out: Path,
    force: bool = False,
    pdf: Annotated[bool, typer.Option("--pdf", help="Also convert .docx to PDF via LibreOffice")] = False,
    logo: Annotated[Path | None, typer.Option("--logo", help="Optional PNG/JPG cover logo")] = None,
    no_chart: Annotated[bool, typer.Option("--no-chart")] = False,
):
    """Render an already-approved Report JSON to .docx (and optionally PDF)."""
    from aai.rendering.charts import convert_docx_to_pdf
    from aai.rendering.vapt_docx import ReleaseBlocked, render_docx
    from aai.schemas.vapt import Report

    try:
        render_docx(
            Report.model_validate_json(report_json.read_text(encoding="utf-8")),
            out,
            force=force,
            include_chart=not no_chart,
            brand_logo=logo,
        )
    except ReleaseBlocked as e:
        console.print(f"[red]{e}[/red]")
        raise typer.Exit(1) from e
    console.print(f"[green]wrote {out}[/green]")
    if pdf:
        pdf_path = convert_docx_to_pdf(out)
        console.print(f"[green]wrote {pdf_path}[/green]")


@vapt.command("export")
def vapt_export(report_json: Path, csv_out: Path = Path("data/outputs/findings.csv")):
    """Export findings register CSV from a Report JSON."""
    from aai.rendering.vapt_exports import export_findings_csv
    from aai.schemas.vapt import Report

    report = Report.model_validate_json(report_json.read_text(encoding="utf-8"))
    export_findings_csv(report, csv_out)
    console.print(f"[green]wrote {csv_out}[/green]")


@vapt.command("corrections")
def vapt_corrections(
    client_id: Annotated[str, typer.Option("--client-id")],
    persist_db: Annotated[bool, typer.Option("--postgres")] = False,
):
    """Summarize consultant edits logged for a client."""
    from aai.agents.vapt.flywheel import summarize_corrections
    from aai.core.tenancy import TenantContext

    console.print_json(data=summarize_corrections(TenantContext(client_id=client_id), persist_db=persist_db))


@vapt.command("promote")
def vapt_promote(
    engagement_id: str,
    finding_id: str,
    client_id: Annotated[str, typer.Option("--client-id")],
    slug: Annotated[str, typer.Option("--slug", help="Finding library slug, e.g. broken-auth")] = "",
    golden_out: Annotated[
        Path | None, typer.Option("--golden-out", help="Export anonymized golden test JSON")
    ] = None,
):
    """Promote an approved finding into data/finding_library/ or an anonymized golden test JSON."""
    from aai.agents.vapt.flywheel import export_to_golden_case, promote_to_library
    from aai.core.tenancy import TenantContext

    ctx = TenantContext(client_id=client_id, actor="cli-promote", role="reviewer")
    if slug:
        p = promote_to_library(ctx, engagement_id, finding_id, slug)
        console.print(f"[green]promoted library entry: {p}[/green]")
    if golden_out is not None:
        gp = export_to_golden_case(ctx, engagement_id, finding_id, golden_out)
        console.print(f"[green]exported golden case: {gp}[/green]")
    if not slug and golden_out is None:
        raise typer.Exit("Specify --slug and/or --golden-out")


@vapt.command("run")
def vapt_run(
    scan: Path,
    engagement: Annotated[Path, typer.Option(..., "--engagement", "-e")],
    client_id: Annotated[str, typer.Option("", "--client-id")] = "",
    out: Path = Path("data/outputs/report.docx"),
    stub: Annotated[bool, typer.Option(help="Use offline StubLLM (no model)")] = False,
    correlate: Annotated[
        bool, typer.Option("--correlate", help="Correlate overlapping findings across tools")
    ] = False,
    no_scrub: Annotated[
        bool, typer.Option("--no-scrub", help="Keep raw secrets inside evidence (not recommended)")
    ] = False,
    persist: Annotated[
        bool, typer.Option("--persist", help="Persist engagement and findings to Postgres")
    ] = False,
    rag: Annotated[
        bool, typer.Option("--rag", help="Ground findings using tenant Qdrant knowledge base")
    ] = False,
):
    """Scan -> enrich -> human review -> report.docx. `engagement` is a JSON with client/engagement/scope."""
    from langgraph.types import Command

    from aai.agents.vapt.graph import Deps, build_graph
    from aai.agents.vapt.library import FindingLibrary
    from aai.agents.vapt.workbench import _build_qdrant_retriever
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
        retriever=_build_qdrant_retriever(ctx) if rag else None,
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
        t.add_row(
            f["id"], f["severity"], f["title"], "YES" if f["needs_review"] else "", "; ".join(f["notes"])
        )
    console.print(t)
    reviewer = typer.prompt("Reviewer name")
    approved = [
        f["id"]
        for f in payload["findings"]
        if typer.confirm(f"Approve {f['id']} ({f['severity']}): {f['title']}?", default=not f["needs_review"])
    ]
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


@vapt.command("export-tickets")
def vapt_export_tickets(
    report_json: Path,
    client_id: Annotated[str, typer.Option("--client-id")] = "default",
    target: Annotated[str, typer.Option("--target")] = "defectdojo",
    project_key: Annotated[str, typer.Option("--project-key")] = "SEC",
    out: Annotated[Path | None, typer.Option("--out", "-o")] = None,
):
    """Export approved findings from a VAPT report JSON to normalized DefectDojo or Jira payloads."""
    from aai.core.tenancy import TenantContext
    from aai.integrations.tickets import write_ticket_outbox
    from aai.schemas.vapt import Report

    rep = Report.model_validate_json(report_json.read_text(encoding="utf-8"))
    res = write_ticket_outbox(
        TenantContext(client_id=client_id, actor="cli-export", role="reviewer"),
        rep,
        target="jira" if target.lower() == "jira" else "defectdojo",
        project_key=project_key,
        out_path=out,
    )
    console.print_json(data=res)


@intel.command("kev-refresh")
def kev_refresh(
    online: Annotated[bool, typer.Option("--online", help="Allow outbound HTTPS on staging host")] = False,
):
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


@audit.command("governance-pack")
def audit_governance_pack(
    client_id: str,
    out: Path = Path("data/outputs/governance_pack.json"),
    postgres: Annotated[bool, typer.Option("--postgres")] = False,
):
    """Export an Audit & Zero-Egress Governance Evidence Pack JSON."""
    from aai.core.governance import build_governance_evidence_pack
    from aai.core.tenancy import TenantContext

    pack = build_governance_evidence_pack(
        TenantContext(client_id=client_id), out_path=out, use_postgres=postgres
    )
    console.print(
        f"[green]wrote {out}[/green] (airgap_compliant={pack['airgap_status']['compliant']}, "
        f"chain_intact={pack['audit_chain']['chain_intact']}, sha256={pack['pack_sha256'][:12]})"
    )


@audit.command("sync-rules")
def audit_sync_rules():
    """Sync local YAML rule versions and SHA-256 checksums into Postgres rule_versions."""
    from aai.core.governance import sync_rule_versions_db

    rows = sync_rule_versions_db()
    console.print(f"[green]Synced {len(rows)} rule sets to Postgres[/green]")


@audit.command("retention")
def audit_retention(
    client_id: Annotated[str, typer.Option("--client-id")] = "",
    days: Annotated[int, typer.Option("--days")] = 365,
    apply: Annotated[bool, typer.Option("--apply", help="Delete matched files older than --days")] = False,
):
    """Preview or enforce artifact retention cleanup while preserving audit chains."""
    from aai.core.governance import enforce_retention_policy
    from aai.core.tenancy import TenantContext

    ctx = TenantContext(client_id=client_id, actor="cli-admin", role="admin") if client_id else None
    console.print_json(data=enforce_retention_policy(ctx, max_age_days=days, dry_run=not apply))


@client_app.command("purge")
def client_purge(
    client_id: str,
    yes: Annotated[
        bool, typer.Option("--yes", help="Confirm permanent deletion of client uploads/outputs")
    ] = False,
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


@contracts_app.command("review")
def contracts_review(
    contract: Path,
    out: Annotated[Path | None, typer.Option("--out", "-o", help="Write tracked-change .docx")] = None,
    allow_unverified: Annotated[bool, typer.Option("--allow-unverified")] = False,
):
    """Evaluate a contract (.docx / .txt) against the playbook and optionally write a redlined .docx."""
    from aai.agents.contracts.review import review_contract_file
    from aai.rendering.redline import ContractReleaseBlocked, apply_redlines

    report = review_contract_file(contract)
    t = Table("Risk", "Clause", "Rule", "Finding")
    for d in report.deviations:
        t.add_row(d.risk.value, d.clause.clause_type, d.rule_ref, d.finding)
    console.print(t)
    console.print(report.summary)
    if report.legal_blockers:
        console.print("[yellow]Legal verification blockers:[/yellow] " + "; ".join(report.legal_blockers))
    if out is not None and contract.suffix.lower() == ".docx":
        try:
            apply_redlines(contract, report, out, allow_unverified=allow_unverified)
            console.print(f"[green]wrote {out}[/green]")
        except ContractReleaseBlocked as e:
            console.print(f"[red]{e}[/red]")
            raise typer.Exit(1) from e


@cloud_app.command("ingest")
def cloud_ingest(scan: Path):
    """Parse an offline Prowler / ScoutSuite / Trivy / SARIF cloud scan."""
    from aai.agents.cloud.parsers import parse_cloud_scan

    found = parse_cloud_scan(scan)
    t = Table("Title", "Severity", "Assets", "ID")
    for f in found:
        t.add_row(f.title, f.tool_severity or "", str(len(f.assets)), f.source_id or "")
    console.print(t)


@compliance_app.command("assess")
def compliance_assess(
    evidence_json: Path,
    client_id: Annotated[str, typer.Option("--client-id")] = "default",
    cloud: Annotated[Path | None, typer.Option("--cloud", help="Optional offline cloud scan JSON")] = None,
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("data/outputs/compliance_crosswalk.xlsx"),
):
    """Assess evidence items (+ optional cloud scan) across ISO 27001, SOC 2, DPDP, CERT-In -> .xlsx."""
    from aai.agents.cloud.parsers import parse_cloud_scan
    from aai.agents.compliance.crosswalk import assess_compliance
    from aai.rendering.xlsx import render_compliance_xlsx
    from aai.schemas.compliance import EvidenceItem

    raw_ev = json.loads(evidence_json.read_text(encoding="utf-8"))
    items = [EvidenceItem.model_validate(x) for x in raw_ev]
    findings = parse_cloud_scan(cloud) if cloud else None
    res = assess_compliance(items, client_id=client_id, findings=findings)
    render_compliance_xlsx(res, out)
    t = Table("Framework", "Covered", "Total", "Coverage %")
    for fw in res.frameworks:
        t.add_row(fw.framework, str(fw.covered_controls), str(fw.total_controls), str(fw.coverage_pct))
    console.print(t)
    console.print(f"[green]wrote {out}[/green]")


@compliance_app.command("grc")
def compliance_grc(
    evidence_json: Path,
    client_id: Annotated[str, typer.Option("--client-id")] = "default",
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("data/outputs/grc_bundle.json"),
):
    """Generate ISO 27001:2022 SoA, Risk Treatment Plan, CAPA & audit checklist JSON."""
    from aai.agents.compliance.crosswalk import assess_compliance
    from aai.agents.compliance.grc import build_grc_bundle
    from aai.schemas.compliance import EvidenceItem

    items = [EvidenceItem.model_validate(x) for x in json.loads(evidence_json.read_text(encoding="utf-8"))]
    bundle = build_grc_bundle(assess_compliance(items, client_id=client_id))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(bundle.model_dump_json(indent=2), encoding="utf-8")
    console.print(f"[green]wrote {out}[/green] (readiness: {bundle.readiness_score_pct}%)")


@redteam_app.command("report")
def redteam_report(
    ops_log: Path,
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("data/outputs/redteam_report.md"),
):
    """Generate a report-only Red Team MITRE ATT&CK & detection-gap report (.md or .docx)."""
    from aai.agents.redteam.report import (
        build_redteam_report,
        load_redteam_file,
        render_redteam_docx,
        render_redteam_markdown,
    )

    rep = build_redteam_report(load_redteam_file(ops_log))
    if out.suffix.lower() == ".docx":
        render_redteam_docx(rep, out)
    else:
        render_redteam_markdown(rep, out)
    console.print(f"[green]wrote {out}[/green] (detection rate: {rep.metrics.detection_rate_pct}%)")


@vciso_app.command("digest")
def vciso_digest(
    reports_dir: Path,
    client_id: Annotated[str, typer.Option("--client-id")] = "default",
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("data/outputs/vciso_digest.md"),
):
    """Aggregate VAPT report JSONs into a vCISO SLA & Risk Register digest (.md or .json)."""
    from aai.agents.vciso.workflows import build_vciso_digest, load_reports_from_dir, render_vciso_markdown

    dig = build_vciso_digest(load_reports_from_dir(reports_dir), client_id=client_id)
    if out.suffix.lower() == ".json":
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(dig.model_dump_json(indent=2), encoding="utf-8")
    else:
        render_vciso_markdown(dig, out)
    console.print(f"[green]wrote {out}[/green] ({dig.board_summary})")


@kb_app.command("index")
def kb_index(
    target: Path,
    client_id: Annotated[str, typer.Option("--client-id")],
    domain: Annotated[str, typer.Option("--domain")] = "vapt",
    doc_type: Annotated[str, typer.Option("--doc-type")] = "reference",
    version: Annotated[str, typer.Option("--version")] = "1.0",
    org_shared: Annotated[
        bool,
        typer.Option(
            "--org-shared", help="Publish to shared read-only org KB (requires admin/reviewer role)"
        ),
    ] = False,
    role: Annotated[str, typer.Option("--role")] = "consultant",
    qdrant: Annotated[bool, typer.Option("--qdrant", help="Also upsert embeddings into Qdrant")] = False,
):
    """Index tenant or org_shared reference documents into offline KB (and optionally Qdrant)."""
    from aai.core.tenancy import TenantContext
    from aai.retrieval.service import SharedKnowledgeService

    ctx = TenantContext(client_id=client_id, actor="cli-kb", role=role)
    res = SharedKnowledgeService().ingest_local_kb(
        ctx,
        domain=domain,
        target=target,
        version=version,
        doc_type=doc_type,
        shared_org=org_shared,
        use_qdrant=qdrant,
    )
    console.print_json(data=res)


@kb_app.command("search")
def kb_search(
    query: str,
    client_id: Annotated[str, typer.Option("--client-id")],
    domain: Annotated[str, typer.Option("--domain")] = "vapt",
    k: int = 5,
    include_org_shared: Annotated[bool, typer.Option("--org-shared/--no-org-shared")] = True,
    qdrant: Annotated[bool, typer.Option("--qdrant", help="Include Qdrant hybrid reranked hits")] = False,
):
    """Search tenant-scoped (and optional read-only org_shared) KB chunks with citations."""
    from aai.core.tenancy import TenantContext
    from aai.retrieval.service import SharedKnowledgeService

    res = SharedKnowledgeService().search(
        TenantContext(client_id=client_id, actor="cli-kb"),
        domain=domain,
        query=query,
        k=k,
        include_org_shared=include_org_shared,
        use_qdrant=qdrant,
    )
    console.print_json(data=res)


@incident_app.command("draft")
def incident_draft(
    source: Path,
    client_name: Annotated[str, typer.Option("--client-name")] = "Client",
    out: Annotated[Path, typer.Option("--out", "-o")] = Path("data/outputs/cert_in_incident.md"),
):
    """Draft a CERT-In 6-hour incident notification and 180-day log checklist from log/JSON."""
    from aai.agents.incident.triage import draft_cert_in_incident, load_incident_file, render_incident_docx

    inp = load_incident_file(source, client_name=client_name)
    draft = draft_cert_in_incident(inp)
    if out.suffix.lower() == ".docx":
        render_incident_docx(draft, out)
    else:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(draft.markdown_draft, encoding="utf-8")
    console.print(
        f"[green]wrote {out}[/green] | Category: {draft.cert_in_category} | "
        f"6h deadline (UTC): {draft.reporting_deadline.isoformat()}"
    )


@docs_app.command("extract")
def docs_extract(path: Path, ocr: Annotated[bool, typer.Option("--ocr")] = False):
    """Extract text, tables, metadata, and provenance chunks from a document."""
    from aai.core.documents import process_document

    console.print_json(data=process_document(path, use_ocr=ocr).model_dump(mode="json"))


@docs_app.command("compare")
def docs_compare(v1: Path, v2: Path):
    """Compare two document versions."""
    from aai.core.documents import compare_documents

    console.print_json(data=compare_documents(v1, v2).model_dump(mode="json"))


@app.command("orchestrate")
def orchestrate_cmd(
    instruction: str,
    client_id: Annotated[str, typer.Option("--client-id")] = "default",
    scan: Annotated[Path | None, typer.Option("--scan")] = None,
    contract: Annotated[Path | None, typer.Option("--contract")] = None,
    reviewer: Annotated[str, typer.Option("--reviewer")] = "Reviewer",
):
    """Plan, execute, verify, and review a multi-agent workflow from natural-language instruction."""
    from aai.core.orchestrator import AgentOrchestrator
    from aai.core.tenancy import TenantContext

    params: dict = {}
    if scan:
        params["scan_path"] = str(scan)
    if contract:
        params["contract_path"] = str(contract)

    ctx = TenantContext(client_id=client_id, actor="cli-operator", role="reviewer")
    orch = AgentOrchestrator()
    plan = orch.plan(ctx, instruction, params=params)
    plan = orch.execute(ctx, plan.plan_id)
    console.print_json(data={"plan_id": plan.plan_id, "status": plan.status, "intents": plan.intents})
    if plan.status == "awaiting_approval" and typer.confirm(
        f"Approve & deliver plan {plan.plan_id}?", default=True
    ):
        delivered = orch.approve(
            TenantContext(client_id=client_id, actor=reviewer, role="reviewer"), plan.plan_id, approved=True
        )
        console.print(f"[green]Plan {delivered.plan_id} status={delivered.status}[/green]")


if __name__ == "__main__":
    app()
