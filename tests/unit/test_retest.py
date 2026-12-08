import json

from aai.agents.vapt.retest import diff_retest, next_finding_number
from aai.schemas.vapt import Asset, AssetType, FindingStatus, RawFinding, Report, SourceTool


def test_diff_retest_detects_open_fixed_and_new(fixtures):
    baseline = Report.model_validate(
        json.loads((fixtures / "sample_report.json").read_text(encoding="utf-8"))
    )
    # Simulate retest: VAPT-001 still open on 1 of 2 endpoints -> PARTIAL; VAPT-002 absent -> candidate FIXED; plus 1 new finding
    new_scan = [
        RawFinding(
            source_tool=SourceTool.BURP,
            title="SQL Injection in /api/v2/search",
            assets=[
                Asset(
                    identifier="https://api.acme.example/v2/search",
                    asset_type=AssetType.API,
                    detail="param: q",
                )
            ],
            cwe=["CWE-89"],
        ),
        RawFinding(
            source_tool=SourceTool.BURP,
            title="Reflected XSS",
            assets=[Asset(identifier="https://app.acme.example/help", asset_type=AssetType.WEB)],
            cwe=["CWE-79"],
        ),
    ]

    diff = diff_retest(baseline, new_scan)
    assert len(diff.matched_open) == 1
    assert diff.matched_open[0].id == "VAPT-001"
    assert diff.matched_open[0].status == FindingStatus.PARTIAL
    assert diff.matched_open[0].previous_finding_id == "VAPT-001"
    assert diff.matched_open[0].reviewer_approved is False

    assert len(diff.candidate_fixed) == 1
    assert diff.candidate_fixed[0].id == "VAPT-002"
    assert diff.candidate_fixed[0].status == FindingStatus.FIXED
    assert diff.candidate_fixed[0].enriched.needs_human_review is True

    assert len(diff.new_findings) == 1
    assert diff.new_findings[0].title == "Reflected XSS"
    assert next_finding_number([*diff.matched_open, *diff.candidate_fixed]) == 3
