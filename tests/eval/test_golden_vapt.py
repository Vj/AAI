"""Golden-set regression. Offline (StubLLM) by default; AAI_EVAL_LIVE=1 uses the real local model."""
import json
import os
from pathlib import Path

import pytest

from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.library import FindingLibrary
from aai.core.llm import StubLLM, get_llm
from aai.schemas.vapt import RawFinding
from aai.scoring.cvss import score_vector

ROOT = Path(__file__).parents[2]
CASES = sorted((ROOT / "data" / "golden" / "vapt").glob("*.json")) or \
        [ROOT / "tests" / "fixtures" / "golden_case_sqli.json"]


def check_case(case: dict, llm) -> list[str]:
    """Returns a list of failures (empty = pass). Shared with scripts/run_eval.py."""
    import re
    raw = RawFinding.model_validate(case.get("raw") or case["input"])   # both key names accepted
    exp = case["expect"]
    lib = FindingLibrary.load().match(raw)
    out, _ = enrich_finding(raw, lib, llm, extra_terms=case.get("redact_terms"))
    fails = []
    try:
        score, sev = score_vector(out.cvss_vector)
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
    if re.search(r"\[(IP|EMAIL|HOST)_\d+\]", blob + " ".join(out.steps_to_reproduce)):
        fails.append("redaction token leaked into output")
    if not out.steps_to_reproduce:
        fails.append("no reproduction steps")
    return fails


@pytest.mark.parametrize("path", CASES, ids=lambda p: p.stem)
def test_golden(path):
    llm = get_llm() if os.environ.get("AAI_EVAL_LIVE") == "1" else StubLLM()
    assert check_case(json.loads(path.read_text(encoding="utf-8")), llm) == []
