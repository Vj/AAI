"""SARIF 2.1.0 -> RawFinding. Works for many SAST/secret/APK tools; wire your own scanners to emit SARIF."""
from __future__ import annotations

import json
import re
from pathlib import Path

from aai.ingestion.mappings import owasp_for
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool

_CWE = re.compile(r"CWE-\d+", re.I)
_LEVEL = {"error": "High", "warning": "Medium", "note": "Low", "none": "Info"}


def parse_sarif(path: str | Path, asset_type: AssetType = AssetType.OTHER,
                source: SourceTool = SourceTool.SARIF) -> list[RawFinding]:
    data = json.loads(Path(path).read_text())
    if "runs" not in data:
        raise ValueError("Not a SARIF file (no 'runs')")
    out: list[RawFinding] = []
    for run in data["runs"]:
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", []) if "id" in r}
        for res in run.get("results", []):
            rid = res.get("ruleId", "")
            rule = rules.get(rid, {})
            tags = " ".join(rule.get("properties", {}).get("tags", []) or [])
            cwes = sorted({c.upper() for c in _CWE.findall(tags + " " + json.dumps(rule))}) or None
            assets = []
            for loc in res.get("locations", []) or [{}]:
                pl = loc.get("physicalLocation", {})
                uri = pl.get("artifactLocation", {}).get("uri", "unknown")
                line = pl.get("region", {}).get("startLine")
                assets.append(Asset(identifier=uri, asset_type=asset_type, detail=f"line {line}" if line else None))
            msg = res.get("message", {}).get("text", "")
            title = rule.get("shortDescription", {}).get("text") or rule.get("name") or rid or "SARIF result"
            out.append(RawFinding(
                source_tool=source, source_id=rid or None, title=title, assets=assets[:20] or
                [Asset(identifier="unknown")], cwe=cwes, owasp=owasp_for(cwes),
                tool_severity=_LEVEL.get(res.get("level", ""), res.get("level")),
                description_raw=msg or None,
                evidence=[Evidence(caption=f"{rid} result", output=msg[:2000])] if msg else [],
            ))
    return out
