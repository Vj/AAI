import json

from aai.ingestion.dedupe import dedupe
from aai.ingestion.parsers.nessus import parse_nessus
from aai.ingestion.parsers.nmap import parse_nmap
from aai.ingestion.parsers.sarif import parse_sarif
from aai.ingestion.parsers.zap import parse_zap
from aai.ingestion.router import parse_scan
from tests.conftest import FIXTURES


def test_burp_parse_and_dedupe():
    raw = parse_scan("burp", FIXTURES / "burp_sample.xml")
    assert len(raw) == 3
    sqli = raw[0]
    assert sqli.cwe == ["CWE-89"] and sqli.owasp.startswith("A03") and sqli.tool_severity == "High"
    assert "SLEEP(5)" in sqli.evidence[0].request  # base64 decoded
    merged = dedupe(raw)
    assert len(merged) == 2
    assert len(next(f for f in merged if f.cwe == ["CWE-89"]).assets) == 2


def test_xxe_is_blocked(tmp_path):
    p = tmp_path / "evil.xml"
    p.write_text(
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a SYSTEM "file:///etc/passwd">]><issues><issue>'
        "<name>&a;</name></issue></issues>"
    )
    import pytest
    from defusedxml.common import DefusedXmlException

    with pytest.raises(DefusedXmlException):
        parse_scan("burp", p)


def test_unknown_tool():
    import pytest

    with pytest.raises(ValueError):
        parse_scan("nope", "x")


def test_sarif(tmp_path):
    p = tmp_path / "a.sarif"
    p.write_text(
        json.dumps(
            {
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "rules": [
                                    {
                                        "id": "R1",
                                        "shortDescription": {"text": "SQL injection"},
                                        "properties": {"tags": ["external/cwe/cwe-89"]},
                                    }
                                ]
                            }
                        },
                        "results": [
                            {
                                "ruleId": "R1",
                                "level": "error",
                                "message": {"text": "tainted"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "src/a.py"},
                                            "region": {"startLine": 7},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        )
    )
    f = parse_sarif(p)[0]
    assert f.cwe == ["CWE-89"] and f.assets[0].detail == "line 7" and f.tool_severity == "High"


def test_zap(tmp_path):
    p = tmp_path / "z.json"
    p.write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@name": "https://x.test",
                        "alerts": [
                            {
                                "pluginid": "40012",
                                "name": "Cross Site Scripting (Reflected)",
                                "riskcode": "3",
                                "cweid": "79",
                                "desc": "<p>d</p>",
                                "instances": [
                                    {
                                        "uri": "https://x.test/a",
                                        "method": "GET",
                                        "param": "q",
                                        "evidence": "<script>",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        )
    )
    f = parse_zap(p)[0]
    assert f.cwe == ["CWE-79"] and f.tool_severity == "High" and f.assets[0].detail == "GET q"


def test_nessus(tmp_path):
    p = tmp_path / "n.nessus"
    p.write_text(
        '<NessusClientData_v2><Report><ReportHost name="10.1.1.1"><ReportItem port="443" svc_name="www" protocol="tcp" '
        'severity="3" pluginID="1" pluginName="TLS bug"><description>d</description><cve>CVE-2024-1234</cve>'
        '<plugin_output>out</plugin_output></ReportItem><ReportItem port="0" severity="0" pluginID="2" pluginName="info"/>'
        "</ReportHost></Report></NessusClientData_v2>"
    )
    fs = parse_nessus(p)
    assert len(fs) == 1 and fs[0].cve == ["CVE-2024-1234"] and fs[0].tool_severity == "High"


def test_nmap(tmp_path):
    p = tmp_path / "n.xml"
    p.write_text(
        '<nmaprun><host><address addr="192.0.2.9"/><ports><port protocol="tcp" portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH"/></port><port protocol="tcp" portid="23"><state state="closed"/></port></ports></host></nmaprun>'
    )
    f = parse_nmap(p)[0]
    assert "22/tcp open ssh OpenSSH" in f.evidence[0].output and "23" not in f.evidence[0].output
