"""Convenience: hybrid search then rerank. Keep retrieval for *context*; policy comes from YAML rules, not similarity."""

from __future__ import annotations

from aai.core.tenancy import TenantContext
from aai.retrieval.qdrant_store import TenantStore
from aai.retrieval.reranker import rerank


def retrieve(
    store: TenantStore,
    ctx: TenantContext,
    domain: str,
    query: str,
    k: int = 6,
    include_org_shared: bool = False,
) -> list[dict]:
    return rerank(
        query,
        store.search(ctx, domain, query, limit=20, include_org_shared=include_org_shared),
        top_k=k,
    )
