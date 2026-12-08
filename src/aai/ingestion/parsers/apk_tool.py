"""Adapter for Staarken's internal APK static-analysis tool output.

TODO: map the field names below to your tool's actual JSON keys. Expected shape (adjust freely):
  {"package": "com.acme.app", "findings": [{"id","title","severity","description","file","line","cwe","evidence"}]}
"""

from __future__ import annotations

import json
from pathlib import Path

from aai.ingestion.parsers.common import check_size, find_cwes, owasp_for_cwes, truncate
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool


def parse_apk_report(path: Path) -> list[RawFinding]:
    path = Path(path)
    check_size(path)
    data = json.loads(path.read_text(encoding="utf-8"))
    pkg = data.get("package", "unknown.apk")
    out = []
    for f in data.get("findings", []):
        cwes = find_cwes(str(f.get("cwe", "")))
        where = f.get("file")
        out.append(
            RawFinding(
                source_tool=SourceTool.APK_STATIC,
                source_id=f.get("id"),
                title=f.get("title", "APK finding"),
                assets=[
                    Asset(
                        identifier=pkg,
                        asset_type=AssetType.MOBILE,
                        detail=f"{where}:{f['line']}" if where and f.get("line") else where,
                    )
                ],
                cwe=cwes or None,
                owasp=f.get("owasp") or owasp_for_cwes(cwes),
                tool_severity=f.get("severity"),
                description_raw=f.get("description"),
                evidence=[Evidence(caption="Static analysis match", output=truncate(f.get("evidence")))]
                if f.get("evidence")
                else [],
            )
        )
    return out
