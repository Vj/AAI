"""Nessus (.nessus v2 XML) -> RawFinding. Informational plugins (severity 0) are skipped."""

from __future__ import annotations

from pathlib import Path

from defusedxml import ElementTree as ET

from aai.ingestion.parsers.common import check_size, find_cwes, owasp_for_cwes, strip_html, truncate
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool

_SEV = {"1": "Low", "2": "Medium", "3": "High", "4": "Critical"}


def _t(el, tag: str) -> str:
    c = el.find(tag)
    return (c.text or "").strip() if c is not None else ""


def parse_nessus(path: str | Path) -> list[RawFinding]:
    path = Path(path)
    check_size(path)
    root = ET.parse(str(path)).getroot()
    if root.tag != "NessusClientData_v2":
        raise ValueError(f"Not a .nessus v2 file (root <{root.tag}>)")
    out: list[RawFinding] = []
    for host in root.iter("ReportHost"):
        name = host.get("name", "unknown")
        for item in host.findall("ReportItem"):
            sev = _SEV.get(item.get("severity", "0"))
            if not sev:
                continue
            cves = sorted({(c.text or "").strip().upper() for c in item.findall("cve") if c.text}) or None
            cwes = find_cwes(" ".join((c.text or "") for c in item.findall("cwe"))) or None
            port, proto, svc = item.get("port", "0"), item.get("protocol", ""), item.get("svc_name", "")
            detail = (f"{port}/{proto} {svc}").strip() if port != "0" else (svc or None)
            output = _t(item, "plugin_output")
            out.append(
                RawFinding(
                    source_tool=SourceTool.NESSUS,
                    source_id=item.get("pluginID"),
                    title=item.get("pluginName") or "Nessus finding",
                    assets=[Asset(identifier=name, asset_type=AssetType.NETWORK, detail=detail)],
                    cve=cves,
                    cwe=cwes,
                    owasp=owasp_for_cwes(cwes),
                    tool_severity=sev,
                    description_raw=strip_html(_t(item, "description")) or None,
                    evidence=[Evidence(caption="Plugin output", output=truncate(output))] if output else [],
                )
            )
    return out
