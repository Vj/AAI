"""Helpers shared by all scanner adapters."""

from __future__ import annotations

import html
import re
from pathlib import Path

from aai.ingestion.mappings import owasp_for

MAX_SCAN_BYTES = 200 * 1024 * 1024  # refuse absurdly large uploads
MAX_EVIDENCE_CHARS = 4000


def owasp_for_cwes(cwes: list[str] | None) -> str | None:
    return owasp_for(cwes)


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
    return sorted(
        {f"CWE-{m}" for m in re.findall(r"CWE[-:\s]?(\d{1,5})", text or "", flags=re.I)},
        key=lambda c: int(c[4:]),
    )
