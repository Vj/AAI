"""Read-only offline cloud & IaC security scan parsers (Phase 3): Prowler, ScoutSuite, Trivy JSON."""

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
    "informational": "Informational",
    "info": "Informational",
}


def parse_prowler(path: str | Path) -> list[RawFinding]:
    """Parse Prowler JSON array / JSONL (v3/v4 native or OCSF) keeping FAIL/non-passing findings."""
    p = Path(path)
    check_size(p)
    text = p.read_text(encoding="utf-8").strip()
    if not text:
        return []
    rows = (
        json.loads(text)
        if text.startswith("[")
        else [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    )
    out: list[RawFinding] = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        status = str(r.get("Status") or r.get("status_code") or r.get("status") or "").upper()
        if status and status not in ("FAIL", "FAILED", "ALARM"):
            continue
        # Handle both Prowler native JSON and OCSF JSON
        finding_info = r.get("finding_info") or {}
        title = r.get("CheckTitle") or finding_info.get("title") or r.get("CheckID") or "Prowler finding"
        check_id = r.get("CheckID") or finding_info.get("uid") or r.get("metadata", {}).get("event_code")
        sev = _SEV.get(str(r.get("Severity") or r.get("severity") or "medium").lower(), "Medium")
        res_id = (
            r.get("ResourceId")
            or r.get("ResourceArn")
            or (
                (r.get("resources") or [{}])[0].get("uid")
                if isinstance(r.get("resources"), list) and r.get("resources")
                else None
            )
            or "cloud-resource"
        )
        svc = r.get("ServiceName") or r.get("cloud", {}).get("provider") or "cloud"
        region = r.get("Region") or ""
        detail = f"{svc} {region}".strip() or None
        desc = r.get("StatusExtended") or r.get("Description") or finding_info.get("desc") or ""
        cwes = find_cwes(desc) or None
        out.append(
            RawFinding(
                source_tool=SourceTool.CLOUD_SCANNER,
                source_id=str(check_id) if check_id else None,
                title=str(title),
                assets=[Asset(identifier=str(res_id), asset_type=AssetType.CLOUD, detail=detail)],
                cwe=cwes,
                owasp=owasp_for_cwes(cwes),
                tool_severity=sev,
                description_raw=desc or None,
                evidence=[Evidence(caption="Cloud check output", output=truncate(desc))] if desc else [],
            )
        )
    return out


def parse_scoutsuite(path: str | Path) -> list[RawFinding]:
    """Parse ScoutSuite JSON (or JS results file stripping leading `scoutsuite_results =`)."""
    p = Path(path)
    check_size(p)
    raw_text = p.read_text(encoding="utf-8").strip()
    if "=" in raw_text[:80] and not raw_text.startswith("{"):
        raw_text = raw_text.split("=", 1)[1].strip().rstrip(";")
    data = json.loads(raw_text)
    services = data.get("services") or {}
    out: list[RawFinding] = []
    for svc_name, svc_obj in services.items():
        if not isinstance(svc_obj, dict):
            continue
        for rule_id, rule in (svc_obj.get("findings") or {}).items():
            if not isinstance(rule, dict):
                continue
            flagged = rule.get("flagged_items", 0)
            if isinstance(flagged, int) and flagged <= 0:
                continue
            items = rule.get("items") or []
            assets = [
                Asset(identifier=str(it), asset_type=AssetType.CLOUD, detail=svc_name) for it in items[:25]
            ] or [Asset(identifier=f"{svc_name}:{rule_id}", asset_type=AssetType.CLOUD)]
            level = str(rule.get("level", "warning")).lower()
            sev = "High" if level == "danger" else ("Medium" if level == "warning" else "Low")
            desc = rule.get("description") or rule.get("rationale") or ""
            out.append(
                RawFinding(
                    source_tool=SourceTool.CLOUD_SCANNER,
                    source_id=str(rule_id),
                    title=rule.get("description") or str(rule_id),
                    assets=assets,
                    tool_severity=sev,
                    description_raw=desc or None,
                    evidence=[
                        Evidence(
                            caption=f"ScoutSuite {svc_name}", output=truncate("\n".join(map(str, items[:10])))
                        )
                    ]
                    if items
                    else [],
                )
            )
    return out


def parse_trivy_json(path: str | Path) -> list[RawFinding]:
    """Parse Trivy JSON (Vulnerabilities + IaC Misconfigurations) -> RawFinding."""
    p = Path(path)
    check_size(p)
    data = json.loads(p.read_text(encoding="utf-8"))
    results = data.get("Results") or []
    out: list[RawFinding] = []
    for res in results:
        if not isinstance(res, dict):
            continue
        target = res.get("Target") or data.get("ArtifactName") or "cloud-artifact"
        for vuln in res.get("Vulnerabilities") or []:
            cve_id = str(vuln.get("VulnerabilityID") or "").upper()
            cves = [cve_id] if cve_id.startswith("CVE-") else None
            cwes = find_cwes(" ".join(vuln.get("CweIDs") or [])) or None
            pkg = vuln.get("PkgName") or ""
            ver = vuln.get("InstalledVersion") or ""
            fixed = vuln.get("FixedVersion") or ""
            out.append(
                RawFinding(
                    source_tool=SourceTool.CLOUD_SCANNER,
                    source_id=cve_id or None,
                    title=vuln.get("Title") or f"{cve_id} in {pkg}".strip(),
                    assets=[
                        Asset(
                            identifier=str(target),
                            asset_type=AssetType.CLOUD,
                            detail=f"{pkg} {ver}".strip() or None,
                        )
                    ],
                    cwe=cwes,
                    cve=cves,
                    owasp=owasp_for_cwes(cwes),
                    tool_severity=_SEV.get(str(vuln.get("Severity", "")).lower(), "Medium"),
                    description_raw=vuln.get("Description") or None,
                    evidence=[
                        Evidence(
                            caption=f"Package {pkg}",
                            output=truncate(f"Installed: {ver} | Fixed: {fixed or 'n/a'}"),
                        )
                    ],
                )
            )
        for mis in res.get("Misconfigurations") or []:
            if str(mis.get("Status", "FAIL")).upper() not in ("FAIL", "FAILED"):
                continue
            cwes = find_cwes(mis.get("Description")) or None
            out.append(
                RawFinding(
                    source_tool=SourceTool.CLOUD_SCANNER,
                    source_id=mis.get("ID"),
                    title=mis.get("Title") or mis.get("ID") or "IaC Misconfiguration",
                    assets=[
                        Asset(identifier=str(target), asset_type=AssetType.CLOUD, detail=mis.get("Type"))
                    ],
                    cwe=cwes,
                    owasp=owasp_for_cwes(cwes),
                    tool_severity=_SEV.get(str(mis.get("Severity", "")).lower(), "Medium"),
                    description_raw=mis.get("Description") or None,
                    evidence=[
                        Evidence(
                            caption=mis.get("ID") or "Misconfiguration",
                            output=truncate(mis.get("Message") or mis.get("Resolution")),
                        )
                    ],
                )
            )
    return out


def parse_cloud_scan(path: str | Path) -> list[RawFinding]:
    p = Path(path)
    check_size(p)
    text = p.read_text(encoding="utf-8").strip()
    if text.startswith("scoutsuite_results") or '"services"' in text[:500]:
        return parse_scoutsuite(p)
    if text.startswith("{"):
        data = json.loads(text)
        if "Results" in data:
            return parse_trivy_json(p)
        if "services" in data:
            return parse_scoutsuite(p)
        if "runs" in data:
            from aai.ingestion.parsers.sarif import parse_sarif

            return parse_sarif(p, asset_type=AssetType.CLOUD, source=SourceTool.CLOUD_SCANNER)
    return parse_prowler(p)
