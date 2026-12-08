import pytest
from defusedxml.common import DefusedXmlException
from pydantic import ValidationError

from aai.ingestion.dedupe import correlate_cross_tool, dedupe
from aai.ingestion.parsers.burp import parse_burp
from aai.ingestion.router import ingest
from aai.schemas.vapt import RawFinding


def test_burp_parse(fixtures):
    found = parse_burp(fixtures / "burp_sample.xml")
    assert len(found) == 3
    sqli = found[0]
    assert sqli.title == "SQL injection" and sqli.cwe == ["CWE-89"]
    assert sqli.owasp == "A03:2021 Injection"
    assert "SLEEP(5)" in sqli.evidence[0].request          # base64 decoded


def test_dedupe_merges_assets(fixtures):
    merged = dedupe(parse_burp(fixtures / "burp_sample.xml"))
    assert len(merged) == 2
    sqli = next(f for f in merged if f.title == "SQL injection")
    assert len(sqli.assets) == 2


def test_xxe_blocked(fixtures):
    with pytest.raises(DefusedXmlException):
        parse_burp(fixtures / "burp_xxe.xml")


def test_sarif(fixtures):
    found = ingest(fixtures / "sarif_sample.json")
    assert found[0].cwe == ["CWE-798"] and found[0].assets[0].detail == "line 12"


def test_router_rejects_unknown(tmp_path):
    p = tmp_path / "x.txt"
    p.write_text("hi")
    with pytest.raises(ValueError):
        ingest(p)


def test_cwe_validation():
    with pytest.raises(ValidationError):
        RawFinding(source_tool="manual", title="t", assets=[{"identifier": "a"}], cwe=["89"])


def test_cross_tool_correlation():
    burp = RawFinding(
        source_tool="burp",
        title="SQL injection",
        assets=[{"identifier": "https://api.acme.example/v2/search", "asset_type": "api", "detail": "q"}],
        cwe=["CWE-89"],
        description_raw="Burp detected SQLi",
    )
    zap = RawFinding(
        source_tool="zap",
        title="SQL Injection - MySQL",
        assets=[{"identifier": "https://api.acme.example/v2/orders", "asset_type": "api", "detail": "sort"}],
        cwe=["CWE-89"],
        description_raw="ZAP detected SQLi",
    )
    merged = correlate_cross_tool([burp, zap])
    assert len(merged) == 1
    assert len(merged[0].assets) == 2
    assert "also detected by zap" in (merged[0].description_raw or "")
