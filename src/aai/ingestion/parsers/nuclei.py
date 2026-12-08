"""Nuclei JSON / JSONL export -> RawFinding."""

from __future__ import annotations

import json
from pathlib import Path

from aai.ingestion.parsers.common import check_size, find_cwes, owasp_for_cwes, truncate
from aai.schemas.vapt import Asset, AssetType, Evidence, RawFinding, SourceTool

_SEV = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "unknown": "Informational",
}


def _iter_records(path: Path) -> list[dict]:
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        data = json.loads(text)
        if not isinstance(data, list):
            raise ValueError("Invalid Nuclei JSON array")
        return [r for r in data if isinstance(r, dict)]
    records: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if isinstance(obj, dict):
            records.append(obj)
    return records


def parse_nuclei(path: str | Path) -> list[RawFinding]:
    p = Path(path)
    check_size(p)
    out: list[RawFinding] = []
    for rec in _iter_records(p):
        if "template-id" not in rec and "info" not in rec:
            raise ValueError(f"Not a Nuclei result record in {p.name}")
        info = rec.get("info") or {}
        cls = info.get("classification") or {}
        cwes = find_cwes(" ".join(str(x) for x in (cls.get("cwe-id") or []))) or None
        raw_cves = cls.get("cve-id") or []
        if isinstance(raw_cves, str):
            raw_cves = [raw_cves]
        cves = sorted({str(c).upper() for c in raw_cves if str(c).upper().startswith("CVE-")}) or None
        target = rec.get("matched-at") or rec.get("host") or rec.get("url") or "unknown"
        atype = AssetType.WEB if str(target).startswith(("http://", "https://")) else AssetType.NETWORK
        detail = rec.get("matcher-name") or rec.get("type") or None
        sev = _SEV.get(str(info.get("severity", "")).lower())

        evidence: list[Evidence] = []
        req = rec.get("request") or rec.get("curl-command")
        resp = rec.get("response")
        extracted = rec.get("extracted-results")
        output = "\n".join(str(x) for x in extracted) if isinstance(extracted, list) else None
        if req or resp or output:
            evidence.append(
                Evidence(
                    caption=f"{info.get('name') or rec.get('template-id')} (Nuclei)",
                    request=truncate(str(req)) if req else None,
                    response=truncate(str(resp)) if resp else None,
                    output=truncate(output) if output else None,
                )
            )

        out.append(
            RawFinding(
                source_tool=SourceTool.WEB_SCANNER,
                source_id=rec.get("template-id"),
                title=info.get("name") or rec.get("template-id") or "Nuclei finding",
                assets=[Asset(identifier=str(target), asset_type=atype, detail=detail)],
                cwe=cwes,
                cve=cves,
                owasp=owasp_for_cwes(cwes),
                tool_severity=sev,
                description_raw=info.get("description") or None,
                evidence=evidence,
            )
        )
    return out
