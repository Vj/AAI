"""Unified Document Intelligence engine (Sections 4 & 9): extraction, tables, metadata, OCR hook, diff & citations."""

from __future__ import annotations

import csv
import difflib
import hashlib
import io
import json
import re
import shutil
import subprocess
import zipfile
from pathlib import Path

from defusedxml import ElementTree as SafeET
from docx import Document
from pydantic import BaseModel, Field

from aai.agents.contracts.pdf_extract import extract_text_from_pdf

_CONFLICT_HOURS_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*(hours?|days?)\b", re.I)


class DocumentMetadata(BaseModel):
    doc_id: str
    filename: str
    format: str
    sha256: str
    version: str = "1.0"
    size_bytes: int
    author: str | None = None
    title: str | None = None
    page_count: int | None = None
    table_count: int = 0
    ocr_used: bool = False
    ocr_status: str = "not_needed"


class ExtractedTable(BaseModel):
    table_index: int
    title: str = ""
    headers: list[str] = Field(default_factory=list)
    rows: list[list[str]] = Field(default_factory=list)
    source_ref: str = ""


class DocumentChunk(BaseModel):
    doc_id: str
    version: str
    chunk_index: int
    section: str
    page: int | None = None
    paragraph_index: int | None = None
    table_index: int | None = None
    text: str
    citation: str


class ProcessedDocument(BaseModel):
    metadata: DocumentMetadata
    text: str
    tables: list[ExtractedTable] = Field(default_factory=list)
    chunks: list[DocumentChunk] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class DocumentDiff(BaseModel):
    v1_name: str
    v2_name: str
    v1_sha256: str
    v2_sha256: str
    identical: bool
    added_lines: list[str] = Field(default_factory=list)
    removed_lines: list[str] = Field(default_factory=list)
    changed_sections: list[str] = Field(default_factory=list)
    summary: str = ""


def ocr_available() -> bool:
    return shutil.which("tesseract") is not None


def _run_tesseract_on_image(image_path: Path) -> str | None:
    cmd = shutil.which("tesseract")
    if not cmd:
        return None
    proc = subprocess.run(
        [cmd, str(image_path), "stdout", "--psm", "3"], capture_output=True, text=True, check=False
    )
    return proc.stdout.strip() if proc.returncode == 0 else None


def _extract_xlsx(path: Path) -> tuple[str, list[ExtractedTable]]:
    tables: list[ExtractedTable] = []
    lines: list[str] = []
    try:
        import openpyxl

        wb = openpyxl.load_workbook(str(path), data_only=True)
        for idx, ws in enumerate(wb.worksheets):
            rows = [["" if v is None else str(v) for v in row] for row in ws.iter_rows(values_only=True)]
            rows = [r for r in rows if any(c.strip() for c in r)]
            headers = rows[0] if rows else []
            body = rows[1:] if len(rows) > 1 else []
            tables.append(
                ExtractedTable(
                    table_index=idx,
                    title=ws.title,
                    headers=headers,
                    rows=body,
                    source_ref=f"sheet:{ws.title}",
                )
            )
            lines.append(f"## Sheet: {ws.title}")
            for r in rows:
                lines.append(" | ".join(r))
        return "\n".join(lines), tables
    except ImportError:
        pass

    ns = {"s": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    with zipfile.ZipFile(path) as zf:
        shared: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            sst = SafeET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in sst.findall("s:si", ns):
                shared.append("".join(t.text or "" for t in si.iter(f"{{{ns['s']}}}t")))
        sheets = sorted(
            n for n in zf.namelist() if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")
        )
        for idx, sname in enumerate(sheets):
            root = SafeET.fromstring(zf.read(sname))
            sheet_rows: list[list[str]] = []
            for row_el in root.findall(".//s:sheetData/s:row", ns):
                vals: list[str] = []
                for c in row_el.findall("s:c", ns):
                    t_attr = c.get("t", "")
                    if t_attr == "inlineStr":
                        txt = "".join(t.text or "" for t in c.iter(f"{{{ns['s']}}}t"))
                    elif t_attr == "s":
                        v_el = c.find("s:v", ns)
                        sidx = (
                            int(v_el.text) if (v_el is not None and v_el.text and v_el.text.isdigit()) else -1
                        )
                        txt = shared[sidx] if 0 <= sidx < len(shared) else ""
                    else:
                        v_el = c.find("s:v", ns)
                        txt = v_el.text if (v_el is not None and v_el.text) else ""
                    vals.append(txt)
                if any(v.strip() for v in vals):
                    sheet_rows.append(vals)
            headers = sheet_rows[0] if sheet_rows else []
            body = sheet_rows[1:] if len(sheet_rows) > 1 else []
            tables.append(
                ExtractedTable(
                    table_index=idx, title=Path(sname).stem, headers=headers, rows=body, source_ref=sname
                )
            )
            lines.append(f"## {Path(sname).stem}")
            for r in sheet_rows:
                lines.append(" | ".join(r))
    return "\n".join(lines), tables


def _extract_csv(path: Path) -> tuple[str, list[ExtractedTable]]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    rows = [r for r in csv.reader(io.StringIO(raw)) if any(c.strip() for c in r)]
    headers = rows[0] if rows else []
    body = rows[1:] if len(rows) > 1 else []
    tbl = ExtractedTable(table_index=0, title=path.name, headers=headers, rows=body, source_ref=path.name)
    return "\n".join(" | ".join(r) for r in rows), [tbl]


def _extract_xml_text(path: Path) -> str:
    root = SafeET.parse(str(path)).getroot()
    parts: list[str] = []
    for el in root.iter():
        txt = (el.text or "").strip()
        if txt:
            parts.append(f"{el.tag}: {txt}")
    return "\n".join(parts)


def validate_safe_document(
    path: Path,
    max_bytes: int = 25 * 1024 * 1024,
    max_zip_uncompressed_bytes: int = 100 * 1024 * 1024,
    max_zip_members: int = 2000,
) -> None:
    """Enforce size bounds and ZIP/OOXML bomb + path-traversal checks before parsing."""
    if not path.is_file():
        raise FileNotFoundError(f"Document not found: {path}")
    raw_size = path.stat().st_size
    if raw_size > max_bytes:
        raise ValueError(f"Document {path.name} exceeds max allowed size ({raw_size} > {max_bytes} bytes)")
    if path.suffix.lower() in {".docx", ".xlsx", ".zip"} and zipfile.is_zipfile(path):
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_zip_members:
                raise ValueError(f"Archive {path.name} exceeds safe member limit ({len(infos)})")
            total_uncompressed = 0
            for info in infos:
                if info.filename.startswith(("/", "\\")) or ".." in Path(info.filename).parts:
                    raise ValueError(f"Unsafe archive entry path in {path.name}: {info.filename!r}")
                total_uncompressed += info.file_size
                if total_uncompressed > max_zip_uncompressed_bytes:
                    raise ValueError(
                        f"Archive {path.name} exceeds safe uncompressed limit ({total_uncompressed} bytes)"
                    )
                if (
                    info.compress_size > 0
                    and info.file_size > 1_000_000
                    and (info.file_size / info.compress_size) > 200
                ):
                    raise ValueError(f"Suspicious compression ratio in {path.name} entry {info.filename!r}")


def process_document(
    path: str | Path,
    version: str = "1.0",
    use_ocr: bool = False,
    max_chunk_chars: int = 900,
    max_bytes: int = 25 * 1024 * 1024,
) -> ProcessedDocument:
    """Extract structured text, tables, metadata, and traceable chunks from PDF, DOCX, XLSX, CSV, TXT, JSON, XML, or PNG."""
    p = Path(path)
    validate_safe_document(p, max_bytes=max_bytes)
    data = p.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    doc_id = f"{p.stem}-{sha[:10]}"
    suffix = p.suffix.lower()
    warnings: list[str] = []
    tables: list[ExtractedTable] = []
    chunks: list[DocumentChunk] = []
    author: str | None = None
    title: str | None = p.stem
    page_count: int | None = None
    ocr_used = False
    ocr_status = "not_needed"

    if suffix == ".docx":
        doc = Document(str(p))
        author = doc.core_properties.author or None
        title = doc.core_properties.title or p.stem
        sec = "Body"
        paras: list[str] = []
        for idx, para in enumerate(doc.paragraphs, start=1):
            t = para.text.strip()
            if not t:
                continue
            if para.style and "heading" in (para.style.name or "").lower():
                sec = t
            paras.append(t)
            chunks.append(
                DocumentChunk(
                    doc_id=doc_id,
                    version=version,
                    chunk_index=len(chunks),
                    section=sec,
                    page=1 + (idx // 35),
                    paragraph_index=idx,
                    text=t[:max_chunk_chars],
                    citation=f"{p.name} v{version} | {sec} | para {idx}",
                )
            )
        for t_idx, tbl in enumerate(doc.tables):
            rows = [[c.text.strip() for c in r.cells] for r in tbl.rows]
            headers = rows[0] if rows else []
            body = rows[1:] if len(rows) > 1 else []
            tables.append(
                ExtractedTable(
                    table_index=t_idx,
                    title=f"Table {t_idx + 1}",
                    headers=headers,
                    rows=body,
                    source_ref=f"table:{t_idx}",
                )
            )
            tbl_txt = "\n".join(" | ".join(r) for r in rows if any(r))
            if tbl_txt:
                chunks.append(
                    DocumentChunk(
                        doc_id=doc_id,
                        version=version,
                        chunk_index=len(chunks),
                        section=f"Table {t_idx + 1}",
                        table_index=t_idx,
                        text=tbl_txt[:max_chunk_chars],
                        citation=f"{p.name} v{version} | table {t_idx + 1}",
                    )
                )
        text = "\n".join(paras)
    elif suffix == ".pdf":
        text = extract_text_from_pdf(p)
        if not text.strip():
            if use_ocr:
                ocr_status = "unavailable_install_tesseract" if not ocr_available() else "no_text_extracted"
                warnings.append(f"PDF yielded no embedded text (ocr_status={ocr_status}).")
            else:
                ocr_status = "text_empty_try_ocr"
                warnings.append(
                    "PDF appears scanned or has no extractable text; pass use_ocr=True with Tesseract."
                )
        page_count = max(1, text.count("\n\n") + 1) if text else 1
        for idx, para in enumerate([ln.strip() for ln in text.splitlines() if ln.strip()], start=1):
            chunks.append(
                DocumentChunk(
                    doc_id=doc_id,
                    version=version,
                    chunk_index=len(chunks),
                    section="PDF Body",
                    page=1 + (idx // 35),
                    paragraph_index=idx,
                    text=para[:max_chunk_chars],
                    citation=f"{p.name} v{version} | page {1 + (idx // 35)} | line {idx}",
                )
            )
    elif suffix == ".xlsx":
        text, tables = _extract_xlsx(p)
    elif suffix == ".csv":
        text, tables = _extract_csv(p)
    elif suffix in (".xml", ".nessus"):
        text = _extract_xml_text(p)
    elif suffix in (".png", ".jpg", ".jpeg", ".tiff"):
        ocr_text = _run_tesseract_on_image(p) if use_ocr else None
        if ocr_text is not None:
            text = ocr_text
            ocr_used = True
            ocr_status = "tesseract_ok"
        else:
            text = ""
            ocr_status = "unavailable_install_tesseract" if not ocr_available() else "ocr_skipped"
            warnings.append(f"Image OCR status: {ocr_status}")
    else:
        raw_txt = p.read_text(encoding="utf-8", errors="replace")
        if suffix == ".json":
            try:
                text = json.dumps(json.loads(raw_txt), indent=2)
            except json.JSONDecodeError:
                text = raw_txt
        else:
            text = raw_txt

    if not chunks and text.strip():
        lines = [ln for ln in text.splitlines() if ln.strip()]
        buf: list[str] = []
        cur_len = 0
        for idx, ln in enumerate(lines, start=1):
            buf.append(ln)
            cur_len += len(ln) + 1
            if cur_len >= max_chunk_chars or idx == len(lines):
                body_txt = "\n".join(buf)
                chunks.append(
                    DocumentChunk(
                        doc_id=doc_id,
                        version=version,
                        chunk_index=len(chunks),
                        section=p.name,
                        paragraph_index=idx,
                        text=body_txt,
                        citation=f"{p.name} v{version} | chunk {len(chunks) + 1}",
                    )
                )
                buf, cur_len = [], 0

    meta = DocumentMetadata(
        doc_id=doc_id,
        filename=p.name,
        format=suffix.lstrip(".") or "txt",
        sha256=sha,
        version=version,
        size_bytes=len(data),
        author=author,
        title=title,
        page_count=page_count,
        table_count=len(tables),
        ocr_used=ocr_used,
        ocr_status=ocr_status,
    )
    return ProcessedDocument(metadata=meta, text=text, tables=tables, chunks=chunks, warnings=warnings)


def compare_documents(path_v1: str | Path, path_v2: str | Path) -> DocumentDiff:
    d1 = process_document(path_v1, version="v1")
    d2 = process_document(path_v2, version="v2")
    l1 = [ln.strip() for ln in d1.text.splitlines() if ln.strip()]
    l2 = [ln.strip() for ln in d2.text.splitlines() if ln.strip()]
    added: list[str] = []
    removed: list[str] = []
    for line in difflib.unified_diff(l1, l2, lineterm=""):
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
        elif line.startswith("-") and not line.startswith("---"):
            removed.append(line[1:])

    changed_secs = sorted({c.section for c in d2.chunks if any(a in c.text for a in added[:20])})
    identical = d1.metadata.sha256 == d2.metadata.sha256 or (not added and not removed)
    summary = (
        "Documents are identical."
        if identical
        else f"Compared {d1.metadata.filename} vs {d2.metadata.filename}: {len(added)} added line(s), {len(removed)} removed line(s)."
    )
    return DocumentDiff(
        v1_name=d1.metadata.filename,
        v2_name=d2.metadata.filename,
        v1_sha256=d1.metadata.sha256,
        v2_sha256=d2.metadata.sha256,
        identical=identical,
        added_lines=added,
        removed_lines=removed,
        changed_sections=changed_secs,
        summary=summary,
    )


def detect_document_conflicts(docs: list[ProcessedDocument]) -> list[dict]:
    """Flag duplicate filenames with diverging hashes or conflicting notification windows across policies."""
    conflicts: list[dict] = []
    by_name: dict[str, list[ProcessedDocument]] = {}
    breach_windows: list[tuple[str, str]] = []

    for d in docs:
        by_name.setdefault(d.metadata.filename, []).append(d)
        for ln in d.text.splitlines():
            if any(k in ln.lower() for k in ("breach", "incident", "notify")):
                for m in _CONFLICT_HOURS_RE.finditer(ln):
                    breach_windows.append((d.metadata.filename, m.group(0).lower()))

    for fname, versions in by_name.items():
        hashes = {v.metadata.sha256 for v in versions}
        if len(hashes) > 1:
            conflicts.append(
                {
                    "type": "version_divergence",
                    "document": fname,
                    "versions": [v.metadata.version for v in versions],
                    "detail": f"Multiple versions of {fname} have different SHA-256 checksums.",
                }
            )

    distinct_windows = sorted({w for _, w in breach_windows})
    if len(distinct_windows) > 1:
        conflicts.append(
            {
                "type": "policy_window_conflict",
                "windows": distinct_windows,
                "sources": sorted({fn for fn, _ in breach_windows}),
                "detail": f"Conflicting incident/breach notification timelines across documents: {distinct_windows}",
            }
        )
    return conflicts


def search_processed_documents(
    docs: list[ProcessedDocument], query: str, top_k: int = 5
) -> list[DocumentChunk]:
    terms = [t for t in re.findall(r"[a-z0-9_-]{2,}", query.lower())]
    if not terms:
        return []
    scored: list[tuple[int, DocumentChunk]] = []
    for d in docs:
        for ch in d.chunks:
            low = ch.text.lower()
            hits = sum(low.count(t) for t in terms)
            if hits > 0:
                scored.append((hits, ch))
    scored.sort(key=lambda pair: -pair[0])
    return [ch for _, ch in scored[:top_k]]
