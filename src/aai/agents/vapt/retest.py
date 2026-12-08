"""Retest diffing: match new scan findings against a prior approved Report while preserving stable IDs."""

from __future__ import annotations

import re
from dataclasses import dataclass

from aai.ingestion.dedupe import _host_key
from aai.schemas.vapt import Finding, FindingStatus, RawFinding, Report


@dataclass
class RetestDiff:
    matched_open: list[Finding]
    candidate_fixed: list[Finding]
    new_findings: list[RawFinding]


def _hosts(raw: RawFinding) -> set[str]:
    return {_host_key(a.identifier) for a in raw.assets}


def _matches(base: RawFinding, new: RawFinding) -> bool:
    if not (_hosts(base) & _hosts(new)):
        return False
    if base.source_tool == new.source_tool and base.source_id and base.source_id == new.source_id:
        return True
    base_cwes = {c.upper() for c in (base.cwe or [])}
    new_cwes = {c.upper() for c in (new.cwe or [])}
    if base_cwes and (base_cwes & new_cwes):
        return True
    return base.title.strip().lower() == new.title.strip().lower()


def next_finding_number(findings: list[Finding]) -> int:
    highest = 0
    for f in findings:
        m = re.search(r"(\d+)$", f.id)
        if m:
            highest = max(highest, int(m.group(1)))
    return highest + 1


def diff_retest(baseline: Report, new_scan: list[RawFinding]) -> RetestDiff:
    """Compare new_scan against baseline Report; return carried findings and genuinely new RawFindings."""
    matched_open: list[Finding] = []
    candidate_fixed: list[Finding] = []
    used_new: set[int] = set()

    for base in baseline.findings:
        if base.status in (FindingStatus.FIXED, FindingStatus.ACCEPTED):
            updated = base.model_copy(deep=True)
            updated.previous_finding_id = base.id
            candidate_fixed.append(updated)
            continue

        hit_idx = next(
            (idx for idx, nf in enumerate(new_scan) if idx not in used_new and _matches(base.raw, nf)),
            None,
        )
        updated = base.model_copy(deep=True)
        updated.previous_finding_id = base.id
        updated.reviewer_approved = False
        updated.enriched.needs_human_review = True

        if hit_idx is not None:
            used_new.add(hit_idx)
            nf = new_scan[hit_idx]
            rem_assets = {(a.identifier, a.detail) for a in nf.assets}
            old_assets = {(a.identifier, a.detail) for a in base.raw.assets}
            if rem_assets and len(rem_assets) < len(old_assets):
                updated.status = FindingStatus.PARTIAL
                updated.retest_notes = (
                    f"Partially fixed: {len(rem_assets)} of {len(old_assets)} asset(s) still affected."
                )
            else:
                updated.status = FindingStatus.OPEN
                updated.retest_notes = "Still reproducible in retest scan; requires remediation."
            matched_open.append(updated)
        else:
            updated.status = FindingStatus.FIXED
            updated.retest_notes = (
                "Not detected in retest scan; verify remediation manually before marking Fixed."
            )
            candidate_fixed.append(updated)

    new_findings = [nf for idx, nf in enumerate(new_scan) if idx not in used_new]
    return RetestDiff(matched_open=matched_open, candidate_fixed=candidate_fixed, new_findings=new_findings)
