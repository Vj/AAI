import json
from pathlib import Path

import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures() -> Path:
    return FIX


@pytest.fixture
def engagement_ctx() -> dict:
    return json.loads((FIX / "engagement.json").read_text())

FIXTURES = FIX   # kept for tests that import it
