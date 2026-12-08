"""OWASP ZAP JSON report (traditional-json) -> RawFinding. One finding per alert, one asset per instance."""

from __future__ import annotations

import json
from pathlib import Path

from aai.ingestion.parsers.common import check_size, find_cwes, owasp_for_cwes, strip_html, truncate
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool

_RISK = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
MAX_INSTANCES = 50


def parse_zap(path: str | Path) -> list[RawFinding]:
    path = Path(path)
    check_size(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if "site" not in data:
        raise ValueError("Not a ZAP JSON report (no 'site')")
    out: list[RawFinding] = []
    for site in data["site"]:
        for alert in site.get("alerts", []):
            cwe_id = str(alert.get("cweid", "")).strip()
            cwes = find_cwes(f"CWE-{cwe_id}") if cwe_id.isdigit() and int(cwe_id) > 0 else []
            assets, evidence = [], []
            for inst in alert.get("instances", [])[:MAX_INSTANCES]:
                method, param = inst.get("method", ""), inst.get("param", "")
                assets.append(
                    Asset(
                        identifier=inst.get("uri") or site.get("@name", "unknown"),
                        asset_type=AssetType.WEB,
                        detail=f"{method} {param}".strip() or None,
                    )
                )
                if inst.get("evidence") and len(evidence) < 3:
                    evidence.append(
                        Evidence(
                            caption=f"{alert.get('name', 'Alert')} evidence",
                            output=truncate(inst["evidence"]),
                        )
                    )
            out.append(
                RawFinding(
                    source_tool=SourceTool.ZAP,
                    source_id=str(alert.get("pluginid")) if alert.get("pluginid") else None,
                    title=alert.get("name") or alert.get("alert") or "ZAP alert",
                    assets=assets
                    or [Asset(identifier=site.get("@name", "unknown"), asset_type=AssetType.WEB)],
                    cwe=cwes or None,
                    owasp=owasp_for_cwes(cwes),
                    tool_severity=_RISK.get(str(alert.get("riskcode", "")), None),
                    description_raw=strip_html(alert.get("desc")) or None,
                    evidence=evidence,
                )
            )
    return out
