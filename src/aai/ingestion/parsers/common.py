"""Helpers shared by all scanner adapters."""
from __future__ import annotations

import html
import re
from pathlib import Path

MAX_SCAN_BYTES = 200 * 1024 * 1024   # refuse absurdly large uploads
MAX_EVIDENCE_CHARS = 4000

# Conservative CWE -> OWASP Top 10 (2021) map. Extend as needed; unknown CWEs stay unmapped.
_OWASP = {
    "A01:2021 Broken Access Control": {22, 284, 285, 352, 639, 862, 863},
    "A02:2021 Cryptographic Failures": {259, 321, 327, 328, 798},
    "A03:2021 Injection": {77, 78, 79, 89, 94, 917},
    "A05:2021 Security Misconfiguration": {611},
    "A07:2021 Identification and Authentication Failures": {287, 307, 384, 613},
    "A10:2021 Server-Side Request Forgery": {918},
}
_CWE_TO_OWASP = {c: name for name, cwes in _OWASP.items() for c in cwes}


def owasp_for_cwes(cwes: list[str] | None) -> str | None:
    for c in cwes or []:
        try:
            hit = _CWE_TO_OWASP.get(int(c.upper().replace("CWE-", "")))
        except ValueError:
            continue
        if hit:
            return hit
    return None


def check_size(path: Path) -> None:
    if path.stat().st_size > MAX_SCAN_BYTES:
        raise ValueError(f"{path.name} exceeds {MAX_SCAN_BYTES // (1024 * 1024)} MB limit")


def strip_html(text: str | None) -> str:
    if not text:
        return ""
    text = re.sub(r"<\s*br\s*/?>|</p>|</li>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n{3,}", "\n\n", html.unescape(text)).strip()


def truncate(text: str | None, limit: int = MAX_EVIDENCE_CHARS) -> str | None:
    if text is None:
        return None
    return text if len(text) <= limit else text[:limit] + f"\n...[truncated {len(text) - limit} chars]"


def find_cwes(text: str | None) -> list[str]:
    return sorted({f"CWE-{m}" for m in re.findall(r"CWE[-:\s]?(\d{1,5})", text or "", flags=re.I)},
                  key=lambda c: int(c[4:]))
