"""Offline golden-set evaluation runner and model-swap regression gate."""

from __future__ import annotations

import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path

from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.library import FindingLibrary
from aai.core.config import ROOT, get_settings
from aai.core.governance import collect_model_inventory
from aai.core.llm import LLM, StubLLM, get_llm
from aai.schemas.vapt import RawFinding
from aai.scoring.cvss import score_vector

_REDACT_LEAK = re.compile(r"\[(IP|EMAIL|HOST)_\d+\]")


def discover_golden_cases() -> list[Path]:
    s = get_settings()
    cases = sorted((s.data_dir / "golden" / "vapt").glob("*.json"))
    if cases:
        return cases
    fallback = ROOT / "tests" / "fixtures" / "golden_case_sqli.json"
    return [fallback] if fallback.exists() else []


def check_golden_case(case: dict, llm: LLM, library: FindingLibrary | None = None) -> list[str]:
    """Deterministic checks for a single golden evaluation case (empty list = pass)."""
    raw = RawFinding.model_validate(case.get("raw") or case["input"])
    exp = case["expect"]
    lib = (library or FindingLibrary.load()).match(raw)
    out, _ = enrich_finding(raw, lib, llm, extra_terms=case.get("redact_terms"))
    fails: list[str] = []
    try:
        _, sev = score_vector(out.cvss_vector)
        if sev.value not in exp.get("severity_in", [sev.value]):
            fails.append(f"severity {sev.value} not in {exp['severity_in']}")
        if not out.cvss_vector.startswith(exp.get("vector_prefix", "")):
            fails.append(f"vector {out.cvss_vector} lacks prefix {exp['vector_prefix']}")
    except Exception as e:
        fails.append(f"bad cvss vector: {e}")

    blob = " ".join([out.description, out.business_impact, out.remediation]).lower()
    for term in exp.get("must_mention", []):
        if term.lower() not in blob:
            fails.append(f"missing term: {term}")
    for bad in exp.get("forbidden_substrings", []):
        if bad.lower() in blob:
            fails.append(f"forbidden text present: {bad}")
    if "library_id" in exp and out.finding_library_id != exp["library_id"]:
        fails.append(f"library id {out.finding_library_id} != {exp['library_id']}")
    if _REDACT_LEAK.search(blob + " ".join(out.steps_to_reproduce)):
        fails.append("redaction token leaked into output")
    if not out.steps_to_reproduce:
        fails.append("no reproduction steps")
    return fails


def run_golden_suite(
    live: bool = False,
    tag: str = "",
    out_dir: Path | None = None,
    cases_paths: list[Path] | None = None,
) -> tuple[dict, Path]:
    paths = cases_paths if cases_paths is not None else discover_golden_cases()
    llm: LLM = get_llm() if live else StubLLM()
    lib = FindingLibrary.load()
    results: list[dict] = []
    t0 = time.time()

    for p in paths:
        case = json.loads(p.read_text(encoding="utf-8"))
        c0 = time.perf_counter()
        fails = check_golden_case(case, llm, library=lib)
        elapsed_ms = round((time.perf_counter() - c0) * 1000.0, 2)
        results.append(
            {
                "case": case.get("name", p.stem),
                "pass": not fails,
                "failures": fails,
                "latency_ms": elapsed_ms,
            }
        )

    passed = sum(1 for r in results if r["pass"])
    target_dir = out_dir or (get_settings().data_dir / "outputs" / "eval")
    target_dir.mkdir(parents=True, exist_ok=True)
    stamp = int(t0)

    report = {
        "timestamp": datetime.now(UTC).isoformat(),
        "mode": "live" if live else "stub",
        "tag": tag or ("live" if live else "stub"),
        "passed": passed,
        "total": len(results),
        "model_inventory": collect_model_inventory(),
        "results": results,
    }
    json_path = target_dir / f"run_{stamp}.json"
    jsonl_path = target_dir / f"run_{stamp}.jsonl"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    jsonl_path.write_text("\n".join(json.dumps(r) for r in results), encoding="utf-8")
    return report, json_path


def _load_eval_results(path: Path) -> dict[str, bool]:
    text = path.read_text(encoding="utf-8").strip()
    if path.suffix.lower() == ".json" or text.startswith("{"):
        data = json.loads(text)
        rows = data.get("results", [])
    else:
        rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    return {str(r["case"]): bool(r["pass"]) for r in rows}


def compare_eval_runs(baseline_path: str | Path, candidate_path: str | Path) -> dict:
    base = _load_eval_results(Path(baseline_path))
    cand = _load_eval_results(Path(candidate_path))
    regressions = sorted(k for k, ok in base.items() if ok and cand.get(k) is False)
    improvements = sorted(k for k, ok in base.items() if not ok and cand.get(k) is True)
    missing_cases = sorted(k for k in base if k not in cand)
    candidate_failures = sorted(k for k, ok in cand.items() if not ok)
    return {
        "baseline": str(baseline_path),
        "candidate": str(candidate_path),
        "baseline_total": len(base),
        "candidate_total": len(cand),
        "regressions": regressions,
        "improvements": improvements,
        "missing_cases": missing_cases,
        "candidate_failures": candidate_failures,
        "gate_passed": len(regressions) == 0 and len(missing_cases) == 0 and len(candidate_failures) == 0,
    }
