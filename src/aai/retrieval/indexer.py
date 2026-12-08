"""Offline Knowledge Base indexer for tenant-isolated Qdrant retrieval."""

from __future__ import annotations

from pathlib import Path

from aai.agents.contracts.pdf_extract import extract_text_from_pdf
from aai.core.audit import log_event
from aai.core.tenancy import TenantContext
from aai.retrieval.qdrant_store import Chunk, TenantStore

_TEXT_EXT = {".txt", ".md", ".yaml", ".yml", ".json", ".csv"}


def chunk_text(text: str, max_chars: int = 900, overlap: int = 120) -> list[str]:
    clean = "\n".join(line.rstrip() for line in text.splitlines()).strip()
    if not clean:
        return []
    if len(clean) <= max_chars:
        return [clean]
    chunks: list[str] = []
    step = max(1, max_chars - overlap)
    for start in range(0, len(clean), step):
        piece = clean[start : start + max_chars].strip()
        if piece:
            chunks.append(piece)
        if start + max_chars >= len(clean):
            break
    return chunks


def extract_document_text(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix == ".docx":
        from docx import Document

        doc = Document(str(path))
        return "\n".join(p.text for p in doc.paragraphs if p.text.strip())
    if suffix == ".pdf":
        return extract_text_from_pdf(path)
    if suffix in _TEXT_EXT:
        return path.read_text(encoding="utf-8", errors="replace")
    raise ValueError(f"Unsupported knowledge base document type: {path.name}")


def index_path(
    store: TenantStore,
    ctx: TenantContext,
    domain: str,
    target: str | Path,
    doc_type: str = "reference",
) -> int:
    """Chunk and upsert tenant-scoped reference documents into Qdrant."""
    ctx.require()
    p = Path(target)
    files = (
        [p]
        if p.is_file()
        else [
            f
            for f in sorted(p.rglob("*"))
            if f.is_file()
            and not f.name.startswith(".")
            and f.suffix.lower() in (_TEXT_EXT | {".docx", ".pdf"})
        ]
    )
    chunks: list[Chunk] = []
    for f in files:
        txt = extract_document_text(f)
        for idx, piece in enumerate(chunk_text(txt), start=1):
            chunks.append(
                Chunk(
                    text=piece,
                    domain=domain,
                    doc_type=doc_type,
                    section=f"{f.name}#part{idx}",
                    extra={"source_file": f.name},
                )
            )
    if not chunks:
        return 0
    store.ensure_collection()
    count = store.upsert(ctx, chunks)
    log_event(
        ctx, "kb.index", resource=str(p.name), detail={"domain": domain, "files": len(files), "chunks": count}
    )
    return count
