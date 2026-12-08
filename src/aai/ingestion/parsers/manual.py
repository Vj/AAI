"""Manual VAPT findings (YAML or JSON) -> RawFinding."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from aai.ingestion.parsers.common import check_size, find_cwes, owasp_for_cwes, truncate
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool


def parse_manual(path: str | Path) -> list[RawFinding]:
    p = Path(path)
    check_size(p)
    text = p.read_text(encoding="utf-8")
    data = json.loads(text) if p.suffix.lower() == ".json" else yaml.safe_load(text)
    rows = data.get("findings") if isinstance(data, dict) else data
    if not isinstance(rows, list):
        raise ValueError("Manual findings file must be a list or contain a 'findings' list")

    out: list[RawFinding] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        cwes = (
            find_cwes(" ".join(str(x) for x in (item.get("cwe") or [])))
            if isinstance(item.get("cwe"), list)
            else find_cwes(str(item.get("cwe") or ""))
        )
        raw_cves = item.get("cve") or []
        if isinstance(raw_cves, str):
            raw_cves = [raw_cves]
        cves = sorted({str(c).upper() for c in raw_cves if str(c).upper().startswith("CVE-")}) or None

        raw_assets = item.get("assets")
        assets: list[Asset] = []
        if isinstance(raw_assets, list):
            for a in raw_assets:
                if isinstance(a, dict):
                    assets.append(Asset.model_validate(a))
                else:
                    assets.append(Asset(identifier=str(a), asset_type=AssetType.OTHER))
        elif item.get("target"):
            assets.append(
                Asset(
                    identifier=str(item["target"]),
                    asset_type=AssetType(item.get("asset_type", "other")),
                    detail=item.get("detail"),
                )
            )
        if not assets:
            assets = [Asset(identifier="unspecified")]

        evidence: list[Evidence] = []
        for idx, ev in enumerate(item.get("evidence") or [], start=1):
            if isinstance(ev, dict):
                evidence.append(
                    Evidence(
                        caption=ev.get("caption") or f"Manual evidence {idx}",
                        request=truncate(ev.get("request")),
                        response=truncate(ev.get("response")),
                        output=truncate(ev.get("output")),
                        screenshot_path=ev.get("screenshot_path"),
                    )
                )
            elif isinstance(ev, str):
                evidence.append(Evidence(caption=f"Manual evidence {idx}", output=truncate(ev)))

        out.append(
            RawFinding(
                source_tool=SourceTool.MANUAL,
                source_id=item.get("id") or item.get("source_id"),
                title=item.get("title") or "Manual finding",
                assets=assets,
                cwe=cwes or None,
                cve=cves,
                owasp=item.get("owasp") or owasp_for_cwes(cwes),
                tool_severity=item.get("severity") or item.get("tool_severity"),
                description_raw=item.get("description") or item.get("description_raw"),
                evidence=evidence,
            )
        )
    return out
