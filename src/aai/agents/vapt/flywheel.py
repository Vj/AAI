"""Human-corrections flywheel: summarize edits and promote approved findings into FindingLibrary / Golden Set."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from aai.agents.vapt.library import LibraryEntry
from aai.agents.vapt.store import list_corrections
from aai.agents.vapt.workbench import load_run
from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.redaction import Redactor, scrub_raw_evidence
from aai.core.tenancy import TenantContext
from aai.schemas.vapt import Finding

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,64}$")


def summarize_corrections(ctx: TenantContext, persist_db: bool = False) -> dict:
    ctx.require()
    rows: list[dict]
    if persist_db:
        rows = list_corrections(ctx)
    else:
        p = get_settings().data_dir / "outputs" / ctx.client_id / "corrections.jsonl"
        rows = (
            [json.loads(ln) for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if p.exists()
            else []
        )

    by_field: dict[str, int] = {}
    by_finding: dict[str, int] = {}
    for r in rows:
        fld = str(r.get("field", "unknown"))
        fid = str(r.get("finding_id", "unknown"))
        by_field[fld] = by_field.get(fld, 0) + 1
        by_finding[fid] = by_finding.get(fid, 0) + 1

    return {
        "client_id": ctx.client_id,
        "total_edits": len(rows),
        "by_field": dict(sorted(by_field.items(), key=lambda kv: (-kv[1], kv[0]))),
        "by_finding": dict(sorted(by_finding.items(), key=lambda kv: (-kv[1], kv[0]))),
        "recent": rows[-20:],
    }


def _find_approved(ctx: TenantContext, engagement_id: str, finding_id: str) -> tuple[dict, Finding]:
    run = load_run(ctx, engagement_id)
    for fd in run["findings"]:
        if fd["id"] == finding_id:
            f = Finding.model_validate(fd)
            if not f.reviewer_approved:
                raise ValueError(f"Finding {finding_id} must be reviewer_approved before promotion")
            return run, f
    raise KeyError(f"Finding {finding_id!r} not found in engagement {engagement_id!r}")


def promote_to_library(
    ctx: TenantContext,
    engagement_id: str,
    finding_id: str,
    slug: str,
    library_dir: Path | None = None,
) -> Path:
    if not _SLUG_RE.fullmatch(slug):
        raise ValueError(f"Invalid slug {slug!r}; use lowercase alphanumeric + hyphens")
    run, f = _find_approved(ctx, engagement_id, finding_id)
    extra_terms = run.get("context", {}).get("redact_terms") or []
    red = Redactor(extra_terms=extra_terms)

    entry = LibraryEntry(
        id=f"LIB-{slug.upper().replace('-', '_')}-001",
        title=red.redact(f.title),
        cwe=list(f.raw.cwe or []),
        match_titles=[red.redact(f.title).lower()],
        owasp=f.raw.owasp,
        default_cvss_vector=f.enriched.cvss_vector,
        description=red.redact(f.enriched.description),
        business_impact=red.redact(f.enriched.business_impact),
        remediation=red.redact(f.enriched.remediation),
        remediation_code=red.redact(f.enriched.remediation_code) if f.enriched.remediation_code else None,
        remediation_code_lang=f.enriched.remediation_code_lang,
    )
    target_dir = library_dir or (get_settings().data_dir / "finding_library")
    target_dir.mkdir(parents=True, exist_ok=True)
    out = target_dir / f"{slug}.yaml"
    out.write_text(yaml.safe_dump(entry.model_dump(exclude_none=True), sort_keys=False), encoding="utf-8")
    log_event(
        ctx,
        "library.promote",
        resource=entry.id,
        detail={"slug": slug, "from": f"{engagement_id}/{finding_id}"},
    )
    return out


def export_to_golden_case(
    ctx: TenantContext,
    engagement_id: str,
    finding_id: str,
    out_path: Path,
) -> Path:
    run, f = _find_approved(ctx, engagement_id, finding_id)
    extra_terms = run.get("context", {}).get("redact_terms") or []
    red = Redactor(extra_terms=extra_terms)
    cleaned_raw = scrub_raw_evidence(f.raw)
    raw_dict = cleaned_raw.model_dump(mode="json")
    raw_dict["title"] = red.redact(cleaned_raw.title)
    if cleaned_raw.description_raw:
        raw_dict["description_raw"] = red.redact(cleaned_raw.description_raw)
    raw_dict["assets"] = [
        {
            "identifier": red.redact(a.identifier),
            "asset_type": a.asset_type.value,
            "detail": red.redact(a.detail) if a.detail else None,
        }
        for a in cleaned_raw.assets
    ]

    case = {
        "name": f"{engagement_id.lower()}-{finding_id.lower()}",
        "raw": raw_dict,
        "expect": {
            "severity_in": [f.severity],
            "vector_prefix": f.enriched.cvss_vector.split("/", 1)[0] + "/",
            **({"library_id": f.enriched.finding_library_id} if f.enriched.finding_library_id else {}),
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(case, indent=2), encoding="utf-8")
    log_event(
        ctx, "eval.export_golden", resource=out_path.name, detail={"from": f"{engagement_id}/{finding_id}"}
    )
    return out_path
