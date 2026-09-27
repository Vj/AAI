import pytest

from aai.ingestion.dedupe import dedupe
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
    with pytest.raises(Exception):   # defusedxml raises EntitiesForbidden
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
    with pytest.raises(Exception):
        RawFinding(source_tool="manual", title="t", assets=[{"identifier": "a"}], cwe=["89"])
