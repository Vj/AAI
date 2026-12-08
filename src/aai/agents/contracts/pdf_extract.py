"""Offline PDF text extractor: uses pypdf when installed, with zero-dependency zlib/stream fallback."""

from __future__ import annotations

import re
import zlib
from pathlib import Path

_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
_BT_RE = re.compile(rb"BT(.*?)ET", re.S)
_STR_OP_RE = re.compile(
    rb"\((?:\\.|[^\\)])*\)\s*(?:Tj|'|\"|\])|\[(.*?)\]\s*TJ|(?<![A-Za-z])(?:T\*|Td|TD|Tm)(?![A-Za-z])",
    re.S,
)
_LIT_RE = re.compile(rb"\(((?:\\.|[^\\)])*)\)", re.S)
_HEX_RE = re.compile(rb"<([0-9A-Fa-f\s]+)>")


def _decode_pdf_literal(raw: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == 92 and i + 1 < n:  # backslash
            nxt = raw[i + 1]
            esc = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}.get(nxt)
            if esc is not None:
                out.append(esc)
                i += 2
                continue
            if 48 <= nxt <= 55:
                oct_digits = raw[i + 1 : i + 4]
                m = re.match(rb"[0-7]{1,3}", oct_digits)
                if m:
                    out.append(int(m.group(0), 8) & 0xFF)
                    i += 1 + len(m.group(0))
                    continue
            out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    if out.startswith(b"\xfe\xff"):
        return out[2:].decode("utf-16-be", errors="replace")
    return out.decode("latin-1", errors="replace")


def _decode_pdf_hex(raw_hex: bytes) -> str:
    cleaned = re.sub(rb"\s+", b"", raw_hex)
    if len(cleaned) % 2 == 1:
        cleaned += b"0"
    data = bytes.fromhex(cleaned.decode("ascii"))
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    return data.decode("latin-1", errors="replace")


def _extract_from_content_stream(stream_bytes: bytes) -> list[str]:
    lines: list[str] = []
    for bt in _BT_RE.findall(stream_bytes):
        parts: list[str] = []
        for token in _STR_OP_RE.finditer(bt):
            raw_tok = token.group(0).strip()
            if raw_tok in (b"Td", b"TD", b"T*", b"Tm"):
                text = "".join(parts).strip()
                if text:
                    lines.append(text)
                parts.clear()
                continue
            arr = token.group(1)
            if arr is not None:
                for lit in _LIT_RE.findall(arr):
                    parts.append(_decode_pdf_literal(lit))
                for hx in _HEX_RE.findall(arr):
                    parts.append(_decode_pdf_hex(hx))
            else:
                for lit in _LIT_RE.findall(raw_tok):
                    parts.append(_decode_pdf_literal(lit))
        text = "".join(parts).strip()
        if text:
            lines.append(text)
    return lines


def extract_text_from_pdf(path: str | Path) -> str:
    p = Path(path)
    try:
        from pypdf import PdfReader

        reader = PdfReader(str(p))
        pages = [page.extract_text() or "" for page in reader.pages]
        joined = "\n\n".join(pg.strip() for pg in pages if pg.strip())
        if joined:
            return joined
    except ImportError:
        pass

    raw = p.read_bytes()
    if not raw.lstrip().startswith(b"%PDF"):
        raise ValueError(f"Not a valid PDF file: {p.name}")

    chunks: list[str] = []
    for stream_data in _STREAM_RE.findall(raw):
        decoded = stream_data
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decoded = zlib.decompress(stream_data, wbits)
                break
            except zlib.error:
                continue
        chunks.extend(_extract_from_content_stream(decoded))
    return "\n".join(chunks)
