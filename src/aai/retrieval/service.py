"""Shared Governed Knowledge Service (Sprint 2):
Tenant-isolated + read-only org_shared RAG with local offline fallback, rich citations & conflict detection.
"""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

from aai.core.audit import log_event
from aai.core.config import get_settings
from aai.core.documents import (
    ProcessedDocument,
    detect_document_conflicts,
    process_document,
)
from aai.core.tenancy import TenantContext, TenantError

_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]+$")
_SUPPORTED_EXT = {
    ".txt",
    ".md",
    ".yaml",
    ".yml",
    ".json",
    ".csv",
    ".xml",
    ".docx",
    ".pdf",
    ".xlsx",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".tif",
    ".tiff",
}


def _validate_token(name: str, label: str) -> str:
    clean = (name or "").strip()
    if not clean or ".." in clean or not _SAFE_ID.fullmatch(clean):
        raise TenantError(f"Invalid {label}: {name!r}")
    return clean


class SharedKnowledgeService:
    """Manages governed tenant-private and org_shared knowledge bases offline."""

    def __init__(self, kb_dir: Path | None = None):
        self.kb_dir = kb_dir or (get_settings().data_dir / "kb")

    def _scope_dir(self, namespace: str, domain: str) -> Path:
        ns = _validate_token(namespace, "namespace")
        dom = _validate_token(domain, "domain")
        return self.kb_dir / ns / dom

    def _collect_files(self, target: Path) -> list[Path]:
        if target.is_file():
            return [target]
        if target.is_dir():
            return [
                p
                for p in sorted(target.rglob("*"))
                if p.is_file()
                and ".processed" not in p.parts
                and not p.name.startswith(".")
                and p.suffix.lower() in _SUPPORTED_EXT
            ]
        raise FileNotFoundError(f"KB target does not exist: {target}")

    def ingest_local_kb(
        self,
        ctx: TenantContext,
        domain: str,
        target: str | Path,
        *,
        version: str = "1.0",
        doc_type: str = "reference",
        shared_org: bool = False,
        use_ocr: bool = False,
        use_qdrant: bool = False,
    ) -> dict[str, Any]:
        """Process, store, and optionally Qdrant-index files into tenant or org_shared KB."""
        ctx.require()
        if ctx.client_id.strip().lower() == "org_shared" and not shared_org:
            shared_org = True
        if shared_org and ctx.role.lower() not in {"admin", "reviewer"}:
            raise PermissionError(
                f"Role {ctx.role!r} cannot publish to org_shared KB; admin or reviewer required."
            )

        namespace = "org_shared" if shared_org else _validate_token(ctx.client_id, "client_id")
        scope_dir = self._scope_dir(namespace, domain)
        processed_dir = scope_dir / ".processed"
        raw_dir = scope_dir / "files"
        processed_dir.mkdir(parents=True, exist_ok=True)
        raw_dir.mkdir(parents=True, exist_ok=True)

        files = self._collect_files(Path(target))
        docs_ingested = 0
        chunks_indexed = 0
        doc_summaries: list[dict[str, Any]] = []

        for f in files:
            doc = process_document(f, version=version, use_ocr=use_ocr)
            safe_stem = re.sub(r"[^A-Za-z0-9._-]+", "_", f.stem)[:60] or "doc"
            proc_file = processed_dir / f"{doc.metadata.sha256[:12]}_{safe_stem}.json"
            proc_file.write_text(doc.model_dump_json(indent=2), encoding="utf-8")

            raw_dest = raw_dir / f"{doc.metadata.sha256[:8]}_{f.name}"
            if not raw_dest.exists():
                shutil.copy2(f, raw_dest)

            docs_ingested += 1
            chunks_indexed += len(doc.chunks)
            doc_summaries.append(
                {
                    "doc_id": doc.metadata.doc_id,
                    "filename": doc.metadata.filename,
                    "version": doc.metadata.version,
                    "sha256": doc.metadata.sha256,
                    "chunks": len(doc.chunks),
                    "tables": doc.metadata.table_count,
                    "scope": namespace,
                    "domain": domain,
                    "doc_type": doc_type,
                }
            )

        qdrant_chunks: int | None = None
        if use_qdrant and files:
            try:
                from aai.retrieval.indexer import index_path
                from aai.retrieval.qdrant_store import TenantStore

                q_ctx = (
                    TenantContext(client_id="org_shared", actor=ctx.actor, role=ctx.role)
                    if shared_org
                    else ctx
                )
                qdrant_chunks = index_path(
                    TenantStore(),
                    q_ctx,
                    domain=domain,
                    target=target,
                    doc_type=doc_type,
                    version=version,
                )
            except Exception:
                qdrant_chunks = None

        all_docs = [d for _, d in self._load_processed_docs(ctx, domain, include_org_shared=shared_org)]
        conflicts = detect_document_conflicts(all_docs)

        log_event(
            ctx,
            "kb.ingest",
            resource=f"{namespace}/{domain}",
            detail={"files": docs_ingested, "chunks": chunks_indexed, "shared_org": shared_org},
        )
        return {
            "scope": namespace,
            "domain": domain,
            "files_ingested": docs_ingested,
            "chunks_indexed": chunks_indexed,
            "qdrant_chunks": qdrant_chunks,
            "documents": doc_summaries,
            "conflicts": conflicts,
        }

    def _load_dir_docs(self, namespace: str, domain: str) -> list[ProcessedDocument]:
        processed_dir = self._scope_dir(namespace, domain) / ".processed"
        if not processed_dir.is_dir():
            return []
        docs: list[ProcessedDocument] = []
        for f in sorted(processed_dir.glob("*.json")):
            try:
                docs.append(ProcessedDocument.model_validate_json(f.read_text(encoding="utf-8")))
            except Exception:
                continue
        return docs

    def _load_processed_docs(
        self, ctx: TenantContext, domain: str, *, include_org_shared: bool = True
    ) -> list[tuple[str, ProcessedDocument]]:
        ctx.require()
        client_ns = _validate_token(ctx.client_id, "client_id")
        pairs: list[tuple[str, ProcessedDocument]] = [
            ("client", d) for d in self._load_dir_docs(client_ns, domain)
        ]
        if include_org_shared and client_ns != "org_shared":
            pairs.extend(("org_shared", d) for d in self._load_dir_docs("org_shared", domain))
        return pairs

    def list_documents(
        self,
        ctx: TenantContext,
        domain: str | None = None,
        *,
        include_org_shared: bool = True,
    ) -> list[dict[str, Any]]:
        ctx.require()
        client_ns = _validate_token(ctx.client_id, "client_id")
        domains: list[str]
        if domain:
            domains = [_validate_token(domain, "domain")]
        else:
            found: set[str] = set()
            for ns in [client_ns] + (["org_shared"] if include_org_shared else []):
                ns_dir = self.kb_dir / ns
                if ns_dir.is_dir():
                    found.update(p.name for p in ns_dir.iterdir() if p.is_dir())
            domains = sorted(found)

        items: list[dict[str, Any]] = []
        for dom in domains:
            for scope, doc in self._load_processed_docs(ctx, dom, include_org_shared=include_org_shared):
                items.append(
                    {
                        "scope": scope,
                        "domain": dom,
                        "doc_id": doc.metadata.doc_id,
                        "filename": doc.metadata.filename,
                        "version": doc.metadata.version,
                        "format": doc.metadata.format,
                        "sha256": doc.metadata.sha256,
                        "chunks": len(doc.chunks),
                        "table_count": doc.metadata.table_count,
                    }
                )
        return items

    def search(
        self,
        ctx: TenantContext,
        domain: str,
        query: str,
        *,
        k: int = 6,
        include_org_shared: bool = True,
        use_qdrant: bool = False,
    ) -> dict[str, Any]:
        """Search tenant KB (+ optional read-only org_shared KB) and return ranked hits, citations & conflicts."""
        ctx.require()
        dom = _validate_token(domain, "domain")
        pairs = self._load_processed_docs(ctx, dom, include_org_shared=include_org_shared)
        docs_only = [d for _, d in pairs]
        conflicts = detect_document_conflicts(docs_only)

        terms = [t for t in re.findall(r"[a-z0-9_-]{2,}", (query or "").lower())]
        q_low = (query or "").strip().lower()
        scored: list[tuple[float, dict[str, Any]]] = []
        seen_keys: set[tuple[str, int]] = set()

        for scope, doc in pairs:
            for ch in doc.chunks:
                low = ch.text.lower()
                term_hits = sum(low.count(t) for t in terms)
                if term_hits <= 0 and q_low and q_low not in low:
                    continue
                phrase_bonus = 3.0 if q_low and q_low in low else 0.0
                # Slight preference for tenant-specific policy over org baseline on ties
                scope_bonus = 0.25 if scope == "client" else 0.0
                score = float(term_hits) + phrase_bonus + scope_bonus
                key = (doc.metadata.doc_id, ch.chunk_index)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                scored.append(
                    (
                        score,
                        {
                            "id": f"{doc.metadata.doc_id}:{ch.chunk_index}",
                            "score": round(score, 3),
                            "scope": scope,
                            "domain": dom,
                            "doc_id": ch.doc_id,
                            "filename": doc.metadata.filename,
                            "version": ch.version,
                            "section": ch.section,
                            "page": ch.page,
                            "table_index": ch.table_index,
                            "citation": ch.citation,
                            "text": ch.text,
                            "backend": "local_kb",
                        },
                    )
                )

        if use_qdrant and q_low:
            try:
                from aai.retrieval.hybrid import retrieve
                from aai.retrieval.qdrant_store import TenantStore

                for qhit in retrieve(
                    TenantStore(), ctx, dom, query, k=k, include_org_shared=include_org_shared
                ):
                    scored.append(
                        (
                            float(qhit.get("score") or 1.0) + 1.0,
                            {
                                "id": str(qhit.get("id", "")),
                                "score": float(qhit.get("score") or 1.0),
                                "scope": "org_shared" if qhit.get("client_id") == "org_shared" else "client",
                                "domain": dom,
                                "doc_id": qhit.get("doc_id") or qhit.get("source_file", "qdrant"),
                                "filename": qhit.get("source_file", "qdrant"),
                                "version": qhit.get("version", "1.0"),
                                "section": qhit.get("section", ""),
                                "page": qhit.get("page"),
                                "table_index": qhit.get("table_index"),
                                "citation": qhit.get("citation") or str(qhit.get("id", "")),
                                "text": qhit.get("text", ""),
                                "backend": "qdrant",
                            },
                        )
                    )
            except Exception:
                pass

        scored.sort(key=lambda pair: -pair[0])
        hits = [item for _, item in scored[:k]]
        citations = [h["citation"] for h in hits if h.get("citation")]
        return {
            "client_id": ctx.client_id,
            "domain": dom,
            "include_org_shared": include_org_shared,
            "query": query,
            "total_docs_searched": len(docs_only),
            "hits": hits,
            "citations": citations,
            "conflicts": conflicts,
        }
