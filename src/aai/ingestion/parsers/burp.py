"""Burp Suite XML export -> RawFinding. Uses defusedxml (XXE/entity-bomb safe). Never use xml.etree directly on uploads."""
from __future__ import annotations

import base64
import re
from pathlib import Path

from defusedxml import ElementTree as ET

from aai.ingestion.mappings import owasp_for
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool

MAX_EVIDENCE_CHARS = 4000
_CWE = re.compile(r"CWE-\d+", re.I)
_TAGS = re.compile(r"<[^>]+>")


def _text(el, tag: str) -> str:
    c = el.find(tag)
    return (c.text or "").strip() if c is not None else ""


def _clean_html(s: str) -> str:
    return re.sub(r"\s+", " ", _TAGS.sub(" ", s)).strip()


def _decode(node) -> str:
    if node is None or not node.text:
        return ""
    raw = node.text
    if node.get("base64") == "true":
        try:
            raw = base64.b64decode(raw).decode("utf-8", errors="replace")
        except Exception:
            return "[undecodable base64 body]"
    return raw[:MAX_EVIDENCE_CHARS] + ("\n[truncated]" if len(raw) > MAX_EVIDENCE_CHARS else "")


def parse_burp(path: str | Path) -> list[RawFinding]:
    root = ET.parse(str(path)).getroot()
    if root.tag != "issues":
        raise ValueError(f"Not a Burp XML export (root <{root.tag}>)")
    findings: list[RawFinding] = []
    for issue in root.findall("issue"):
        host = _text(issue, "host")
        loc = _text(issue, "location") or _text(issue, "path")
        ident = host + _text(issue, "path") if host else loc
        classes = _text(issue, "vulnerabilityClassifications")
        cwes = sorted({c.upper() for c in _CWE.findall(classes)}) or None
        evidence: list[Evidence] = []
        for rr in issue.findall("requestresponse")[:2]:
            evidence.append(Evidence(
                caption=f"{_text(issue, 'name')} (Burp request/response)",
                request=_decode(rr.find("request")) or None,
                response=_decode(rr.find("response")) or None,
            ))
        findings.append(RawFinding(
            source_tool=SourceTool.BURP,
            source_id=_text(issue, "type") or None,
            title=_text(issue, "name") or "Untitled Burp issue",
            assets=[Asset(identifier=ident or "unknown", asset_type=AssetType.WEB, detail=loc or None)],
            cwe=cwes,
            owasp=owasp_for(cwes),
            tool_severity=_text(issue, "severity") or None,
            description_raw=_clean_html(_text(issue, "issueBackground") + " " + _text(issue, "issueDetail")) or None,
            evidence=evidence,
        ))
    return findings
