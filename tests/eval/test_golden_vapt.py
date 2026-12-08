"""Golden-set regression. Offline (StubLLM) by default; AAI_EVAL_LIVE=1 uses the real local model."""

import json
import os
from pathlib import Path

import pytest

from aai.core.eval_ops import check_golden_case, discover_golden_cases
from aai.core.llm import StubLLM, get_llm

ROOT = Path(__file__).parents[2]
CASES = discover_golden_cases()


def check_case(case: dict, llm) -> list[str]:
    """Returns a list of failures (empty = pass). Shared helper."""
    return check_golden_case(case, llm)


@pytest.mark.parametrize("path", CASES, ids=lambda p: p.stem)
def test_golden(path):
    llm = get_llm() if os.environ.get("AAI_EVAL_LIVE") == "1" else StubLLM()
    assert check_case(json.loads(path.read_text(encoding="utf-8")), llm) == []
