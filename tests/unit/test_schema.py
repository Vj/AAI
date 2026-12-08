import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from aai.schemas.vapt import CVSSVector, Report, Severity

FIX = Path(__file__).parents[1] / "fixtures"


def test_cvss_score_and_severity():
    v = CVSSVector(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert v.score == 9.8 and v.severity == Severity.CRITICAL


def test_bad_vector_rejected():
    with pytest.raises(ValidationError):
        CVSSVector(vector="CVSS:3.1/AV:N/garbage")
    with pytest.raises(ValidationError):
        CVSSVector(vector="not a vector")


def test_report_sorted_and_counts():
    data = json.loads((FIX / "sample_report.json").read_text(encoding="utf-8"))
    data["findings"].reverse()
    r = Report.model_validate(data)
    assert [f.id for f in r.findings] == ["VAPT-001", "VAPT-002"]  # Critical before Medium
    assert r.counts["Critical"] == 1 and r.counts["Medium"] == 1 and r.counts["Total"] == 2


def test_release_gate_blocks_unapproved():
    data = json.loads((FIX / "sample_report.json").read_text(encoding="utf-8"))
    data["findings"][0]["reviewer_approved"] = False
    r = Report.model_validate(data)
    assert any("not approved" in b for b in r.release_blockers())


def test_duplicate_ids_rejected():
    data = json.loads((FIX / "sample_report.json").read_text(encoding="utf-8"))
    data["findings"][1]["id"] = data["findings"][0]["id"]
    with pytest.raises(ValidationError):
        Report.model_validate(data)


def test_four_eyes_blocks_self_review():
    data = json.loads((FIX / "sample_report.json").read_text(encoding="utf-8"))
    data["engagement"]["reviewer_name"] = "tester a"
    r = Report.model_validate(data)
    assert any("Separation of duties" in b for b in r.release_blockers(enforce_four_eyes=True))
    assert r.release_blockers(enforce_four_eyes=False) == []
