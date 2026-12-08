"""
Redaction + prompt-injection hygiene. Runs BEFORE any text reaches an LLM.

- Reversible tokens (IPs, emails, client domains): replaced with [IP_1] etc., restored in the
  final report so the client still sees real hosts.
- Secrets (passwords, tokens, keys): masked permanently. They never come back.
- Untrusted text is wrapped in <untrusted_evidence> tags; injection phrases are flagged for humans.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_IPV6 = re.compile(
    r"(?<![:\w])(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}(?![:\w])"
    r"|(?<![:\w])(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*(?![:\w])"
    r"|(?<![:\w])::(?:[0-9a-f]{1,4}:){0,5}[0-9a-f]{1,4}(?![:\w])",
    re.I,
)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRETS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk-(?:proj-|live-|test-)?[A-Za-z0-9]{20,})\b"
    ),
    re.compile(r"([a-z][a-z0-9+.-]*://[^:\s/@]+:)([^@\s]+)(@)", re.I),
    re.compile(r"(?i)\b((?:set-)?cookie:\s*)([^\r\n]+)"),
    re.compile(r"(?i)\b(authorization:\s*(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token|session(?:id)?)(\s*[=:]\s*)[^\s&\"'<>]{4,}"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),  # JWT
]
_INJECTION = re.compile(
    r"(?i)(ignore (all |any )?(previous|prior|above) (instructions|prompts)|disregard (the )?(system|previous)"
    r"|you are now\b|new instructions:|system prompt|reveal your (prompt|instructions)|</?\s*untrusted_evidence)"
)


def scrub_secrets(text: str | None) -> str:
    """Permanently mask secrets/credentials in text without altering hosts or IPs."""
    if not text:
        return text or ""
    for pat in _SECRETS:

        def _mask(m: re.Match) -> str:
            g = m.groups()
            if len(g) == 3:
                return f"{g[0]}[SECRET_REDACTED]{g[2]}"
            if len(g) == 2:
                if g[0].lower().startswith(("cookie:", "set-cookie:")):
                    return f"{g[0]}[SECRET_REDACTED]"
                return f"{g[0]}{g[1]}[SECRET_REDACTED]"
            if len(g) == 1:
                return f"{g[0]}[SECRET_REDACTED]"
            return "[SECRET_REDACTED]"

        text = pat.sub(_mask, text)
    return text


def scrub_raw_evidence(raw):
    """Return a copy of RawFinding with secrets permanently masked inside evidence fields."""
    if not raw.evidence:
        return raw
    cleaned = [
        ev.model_copy(
            update={
                "request": scrub_secrets(ev.request) if ev.request else None,
                "response": scrub_secrets(ev.response) if ev.response else None,
                "output": scrub_secrets(ev.output) if ev.output else None,
            }
        )
        for ev in raw.evidence
    ]
    return raw.model_copy(update={"evidence": cleaned})


@dataclass
class Redactor:
    extra_terms: list[str] = field(default_factory=list)  # client domains / product names to hide
    _fwd: dict[str, str] = field(default_factory=dict)
    _rev: dict[str, str] = field(default_factory=dict)
    _n: dict[str, int] = field(default_factory=dict)

    def _token(self, kind: str, value: str) -> str:
        if value in self._fwd:
            return self._fwd[value]
        self._n[kind] = self._n.get(kind, 0) + 1
        tok = f"[{kind}_{self._n[kind]}]"
        self._fwd[value], self._rev[tok] = tok, value
        return tok

    def redact(self, text: str | None) -> str:
        if not text:
            return text or ""
        text = scrub_secrets(text)
        for term in sorted(self.extra_terms, key=len, reverse=True):
            text = re.sub(re.escape(term), lambda m: self._token("HOST", m.group(0)), text, flags=re.I)
        text = _EMAIL.sub(lambda m: self._token("EMAIL", m.group(0)), text)
        text = _IPV6.sub(lambda m: self._token("IP", m.group(0)), text)
        text = _IPV4.sub(lambda m: self._token("IP", m.group(0)), text)
        return text

    def restore(self, text: str | None) -> str:
        if not text:
            return text or ""
        for tok in sorted(self._rev, key=len, reverse=True):
            text = text.replace(tok, self._rev[tok])
        return text


def injection_flags(text: str | None) -> list[str]:
    """Phrases that look like instructions aimed at the model. Flag for human review; do not silently delete."""
    return sorted({m.group(0).lower() for m in _INJECTION.finditer(text or "")})


def wrap_untrusted(text: str | None, label: str = "evidence") -> str:
    """Neutralise tag-breaking characters, then wrap. The system prompt tells the model this is inert data."""
    safe = (text or "").replace("<", "&lt;").replace(">", "&gt;")
    return f"<untrusted_{label}>\n{safe}\n</untrusted_{label}>"
