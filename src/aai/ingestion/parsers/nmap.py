"""Nmap XML -> one 'exposed services' finding per host listing OPEN ports only."""

from __future__ import annotations

from pathlib import Path

from defusedxml import ElementTree as ET

from aai.ingestion.parsers.common import check_size
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool


def parse_nmap(path: str | Path) -> list[RawFinding]:
    path = Path(path)
    check_size(path)
    root = ET.parse(str(path)).getroot()
    if root.tag != "nmaprun":
        raise ValueError(f"Not an Nmap XML file (root <{root.tag}>)")
    out: list[RawFinding] = []
    for host in root.findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr", "unknown") if addr_el is not None else "unknown"
        lines = []
        for port in host.iterfind("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            parts = [svc.get(k, "") for k in ("name", "product", "version")] if svc is not None else []
            lines.append(
                f"{port.get('portid')}/{port.get('protocol')} open " + " ".join(p for p in parts if p)
            )
        if not lines:
            continue
        out.append(
            RawFinding(
                source_tool=SourceTool.NMAP,
                source_id="open-ports",
                title="Exposed network services",
                assets=[Asset(identifier=addr, asset_type=AssetType.NETWORK)],
                tool_severity="Informational",
                description_raw="Open TCP/UDP ports and detected services discovered by port scan.",
                evidence=[
                    Evidence(caption="Nmap open ports", output="\n".join(line.strip() for line in lines))
                ],
            )
        )
    return out
