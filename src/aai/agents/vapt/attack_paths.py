"""Advisory VAPT multi-finding attack-path synthesis (never executes exploits)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from aai.schemas.vapt import Finding, RawFinding


class AttackPathCandidate(BaseModel):
    path_id: str
    title: str
    finding_ids: list[str] = Field(default_factory=list)
    steps: list[str] = Field(default_factory=list)
    target_impact: str
    advisory_note: str = "Advisory hypothesis from correlated findings; verify manually."


def _extract_pairs(items: list[Finding] | list[RawFinding]) -> list[tuple[str, set[str], str]]:
    out: list[tuple[str, set[str], str]] = []
    for idx, item in enumerate(items, start=1):
        if isinstance(item, Finding):
            fid = item.id
            cwes = {c.upper() for c in (item.raw.cwe or [])}
            title = item.title.lower()
        else:
            fid = item.source_id or f"RAW-{idx:03d}"
            cwes = {c.upper() for c in (item.cwe or [])}
            title = item.title.lower()
        out.append((fid, cwes, title))
    return out


def suggest_attack_paths(findings: list[Finding] | list[RawFinding]) -> list[AttackPathCandidate]:
    rows = _extract_pairs(findings)
    paths: list[AttackPathCandidate] = []

    def _matching_ids(cwes: set[str], keywords: tuple[str, ...]) -> list[str]:
        return [fid for fid, fcwes, title in rows if (fcwes & cwes) or any(kw in title for kw in keywords)]

    ssrf_ids = _matching_ids({"CWE-918"}, ("ssrf", "server-side request"))
    secret_ids = _matching_ids(
        {"CWE-798", "CWE-259", "CWE-522"}, ("secret", "credential", "iam", "token", "key")
    )
    if ssrf_ids and secret_ids:
        paths.append(
            AttackPathCandidate(
                path_id="AP-001",
                title="SSRF to Internal Metadata / Credential Pivot",
                finding_ids=sorted({*ssrf_ids, *secret_ids}),
                steps=[
                    "Exploit SSRF vector to probe internal metadata or management services.",
                    "Harvest exposed credentials or session tokens from internal endpoints.",
                    "Pivot to authenticated cloud or administrative APIs.",
                ],
                target_impact="Unauthorised lateral movement and administrative cloud/data access.",
            )
        )

    xss_ids = _matching_ids({"CWE-79"}, ("xss", "cross-site scripting"))
    sess_ids = _matching_ids({"CWE-598", "CWE-693", "CWE-384"}, ("session", "cookie", "header", "httponly"))
    if xss_ids and sess_ids:
        paths.append(
            AttackPathCandidate(
                path_id=f"AP-{len(paths) + 1:03d}",
                title="XSS + Weak Session Controls Account Takeover Chain",
                finding_ids=sorted({*xss_ids, *sess_ids}),
                steps=[
                    "Deliver script payload via vulnerable XSS endpoint.",
                    "Read/replay exposed session token lacking HttpOnly or URL protection.",
                    "Impersonate victim session across authenticated workflows.",
                ],
                target_impact="Full account takeover of standard or privileged portal users.",
            )
        )

    auth_ids = _matching_ids(
        {"CWE-639", "CWE-862", "CWE-863", "CWE-287"}, ("idor", "access control", "bypass", "auth")
    )
    inj_ids = _matching_ids(
        {"CWE-89", "CWE-78", "CWE-94"}, ("sql injection", "sqli", "command injection", "rce")
    )
    if auth_ids and inj_ids:
        paths.append(
            AttackPathCandidate(
                path_id=f"AP-{len(paths) + 1:03d}",
                title="Access Control Bypass to Injection / Data Exfiltration",
                finding_ids=sorted({*auth_ids, *inj_ids}),
                steps=[
                    "Bypass tenant or object-level authorization checks via IDOR/access flaw.",
                    "Reach restricted administrative or query endpoints.",
                    "Exploit injection vulnerability to extract or modify backend records.",
                ],
                target_impact="Cross-tenant database compromise and potential host execution.",
            )
        )

    return paths
