"""Sniff the file type and dispatch to the right parser. Unknown types fail loudly."""

from __future__ import annotations

import json
from pathlib import Path

from defusedxml import ElementTree as ET

from aai.ingestion.dedupe import correlate_cross_tool, dedupe
from aai.ingestion.parsers.apk_tool import parse_apk_report
from aai.ingestion.parsers.burp import parse_burp
from aai.ingestion.parsers.manual import parse_manual
from aai.ingestion.parsers.nessus import parse_nessus
from aai.ingestion.parsers.nmap import parse_nmap
from aai.ingestion.parsers.nuclei import parse_nuclei
from aai.ingestion.parsers.sarif import parse_sarif
from aai.ingestion.parsers.zap import parse_zap
from aai.schemas.vapt import RawFinding

PARSERS = {
    "burp": parse_burp,
    "nessus": parse_nessus,
    "nmap": parse_nmap,
    "sarif": parse_sarif,
    "zap": parse_zap,
    "apk": parse_apk_report,
    "nuclei": parse_nuclei,
    "manual": parse_manual,
}
_ROOTS = {"issues": "burp", "NessusClientData_v2": "nessus", "nmaprun": "nmap"}


def detect(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in (".xml", ".nessus"):
        for _, el in ET.iterparse(str(path), events=("start",)):
            return _ROOTS.get(el.tag, f"xml:{el.tag}")
    if suffix in (".jsonl", ".ndjson"):
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict) and ("template-id" in obj or "info" in obj):
                return "nuclei"
            break
    if suffix in (".yaml", ".yml"):
        import yaml

        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and "findings" in data or isinstance(data, list):
            return "manual"
    if suffix in (".json", ".sarif"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list) and data and isinstance(data[0], dict):
            if "template-id" in data[0] or "info" in data[0]:
                return "nuclei"
            return "manual"
        if isinstance(data, dict):
            if "runs" in data:
                return "sarif"
            if "site" in data:
                return "zap"
            if "package" in data and "findings" in data:
                return "apk"
            if "findings" in data:
                return "manual"
    return "unknown"


def parse_scan(tool: str, path: str | Path) -> list[RawFinding]:
    """Parse with an explicitly named tool adapter (no sniffing)."""
    if tool not in PARSERS:
        raise ValueError(f"Unknown scanner {tool!r}; supported: {sorted(PARSERS)}")
    return PARSERS[tool](Path(path))


def ingest(path: str | Path, do_dedupe: bool = True, correlate: bool = False) -> list[RawFinding]:
    p = Path(path)
    kind = detect(p)
    if kind not in PARSERS:
        raise ValueError(f"Unsupported or unrecognised scan file: {p.name} (detected: {kind})")
    found = parse_scan(kind, p)
    if do_dedupe:
        found = dedupe(found)
    if correlate:
        found = correlate_cross_tool(found)
    return found
