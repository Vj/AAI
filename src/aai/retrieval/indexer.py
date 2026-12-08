"""Offline Knowledge Base indexer for tenant-isolated Qdrant retrieval."""

from __future__ import annotations

from pathlib import Path

from aai.core.audit import log_event
from aai.core.documents import process_document
from aai.core.tenancy import TenantContext
from aai.retrieval.qdrant_store import Chunk, TenantStore

_TEXT_EXT = {".txt", ".md", ".yaml", ".yml", ".json", ".csv", ".xml", ".docx", ".pdf", ".xlsx"}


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
    return process_document(path).text


def index_path(
    store: TenantStore,
    ctx: TenantContext,
    domain: str,
    target: str | Path,
    doc_type: str = "reference",
    version: str = "1.0",
) -> int:
    """Chunk and upsert tenant-scoped reference documents (with citations) into Qdrant."""
    ctx.require()
    p = Path(target)
    files = (
        [p]
        if p.is_file()
        else [
            f
            for f in sorted(p.rglob("*"))
            if f.is_file() and not f.name.startswith(".") and f.suffix.lower() in _TEXT_EXT
        ]
    )
    chunks: list[Chunk] = []
    for f in files:
        processed = process_document(f, version=version)
        for ch in processed.chunks:
            chunks.append(
                Chunk(
                    text=ch.text,
                    domain=domain,
                    doc_type=doc_type,
                    section=ch.section,
                    extra={
                        "source_file": f.name,
                        "doc_id": ch.doc_id,
                        "version": ch.version,
                        "page": ch.page,
                        "citation": ch.citation,
                    },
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
