"""Final outbound DLP gate: verifies rendered deliverables contain no leaked secrets, tokens, or template tags."""

from __future__ import annotations

import html
import re
import zipfile
from pathlib import Path

_RE_REDACT_TOKEN = re.compile(r"\[(IP|EMAIL|HOST)_\d+\]")
_RE_JINJA = re.compile(r"\{\{[^}]+\}\}|\{%[^%]+%\}")
_RE_SECRETS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "provider_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b"),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "bearer_or_basic",
        re.compile(
            r"(?i)\bauthorization:\s*(?:bearer|basic)\s+(?!\[SECRET_REDACTED\])[A-Za-z0-9._~+/=-]{8,}"
        ),
    ),
    (
        "inline_secret",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token|session(?:id)?)\s*[=:]\s*(?!\[SECRET_REDACTED\])[^\s&\"'<>]{6,}"
        ),
    ),
]


def scan_text_for_dlp(text: str) -> list[str]:
    """Return human-readable DLP violation descriptions (empty list = clean)."""
    if not text:
        return []
    issues: list[str] = []
    toks = sorted({m.group(0) for m in _RE_REDACT_TOKEN.finditer(text)})
    if toks:
        issues.append(f"unrestored redaction token(s): {toks}")
    if _RE_JINJA.search(text):
        issues.append("unrendered Jinja template syntax remains")
    for kind, pat in _RE_SECRETS:
        if pat.search(text):
            issues.append(f"potential unredacted secret ({kind})")
    return issues


def verify_docx_dlp(docx_path: str | Path) -> list[str]:
    """Scan all content XML parts of a rendered .docx (body, tables, headers, footers, comments)."""
    p = Path(docx_path)
    issues: list[str] = []
    with zipfile.ZipFile(p) as zf:
        for name in sorted(zf.namelist()):
            if not name.startswith("word/") or not name.endswith(".xml"):
                continue
            if any(
                part in name
                for part in ("styles", "fontTable", "settings", "numbering", "theme", "webSettings")
            ):
                continue
            xml_text = zf.read(name).decode("utf-8", errors="replace")
            plain = html.unescape(re.sub(r"<[^>]+>", " ", xml_text))
            for err in scan_text_for_dlp(plain):
                issues.append(f"{name}: {err}")
    return issues
