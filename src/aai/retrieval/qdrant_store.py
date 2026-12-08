"""
Tenant-isolated hybrid store (dense + BM25 sparse, RRF fusion). Needs extras: pip install -e ".[retrieval]".
Every read goes through qdrant_tenant_filter(); there is no unfiltered search method by design.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field

from aai.core.config import get_settings
from aai.core.tenancy import TenantContext, qdrant_tenant_filter

COLLECTION = "aai_chunks"
DENSE_MODEL = "BAAI/bge-small-en-v1.5"  # runs on CPU; 384 dims
DENSE_DIM = 384


@dataclass
class Chunk:
    text: str
    domain: str
    doc_type: str = ""
    section: str = ""
    is_mandatory: bool = False
    extra: dict = field(default_factory=dict)


class TenantStore:
    def __init__(self, client=None):
        s = get_settings()
        if s.offline:
            os.environ.setdefault("HF_HUB_OFFLINE", "1")
            os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
        from fastembed import SparseTextEmbedding, TextEmbedding
        from qdrant_client import QdrantClient

        cache_dir = str(s.effective_fastembed_cache())
        self.q = client or QdrantClient(url=s.qdrant_url)
        self._dense = TextEmbedding(DENSE_MODEL, cache_dir=cache_dir)
        self._sparse = SparseTextEmbedding("Qdrant/bm25", cache_dir=cache_dir)

    def ensure_collection(self) -> None:
        from qdrant_client.http import models as m

        if self.q.collection_exists(COLLECTION):
            return
        self.q.create_collection(
            COLLECTION,
            vectors_config={"dense": m.VectorParams(size=DENSE_DIM, distance=m.Distance.COSINE)},
            sparse_vectors_config={"bm25": m.SparseVectorParams(modifier=m.Modifier.IDF)},
        )
        # client_id is the tenant key: Qdrant co-locates a tenant's data for fast, isolated reads
        self.q.create_payload_index(
            COLLECTION, "client_id", m.KeywordIndexParams(type="keyword", is_tenant=True)
        )
        self.q.create_payload_index(COLLECTION, "domain", m.KeywordIndexParams(type="keyword"))
        self.q.create_payload_index(COLLECTION, "doc_type", m.KeywordIndexParams(type="keyword"))

    def upsert(self, ctx: TenantContext, chunks: list[Chunk]) -> int:
        from qdrant_client.http import models as m

        ctx.require()
        texts = [c.text for c in chunks]
        dense = list(self._dense.embed(texts))
        sparse = list(self._sparse.embed(texts))
        points = [
            m.PointStruct(
                id=str(uuid.uuid4()),
                vector={
                    "dense": d.tolist(),
                    "bm25": m.SparseVector(indices=s.indices.tolist(), values=s.values.tolist()),
                },
                payload={
                    "client_id": ctx.client_id,
                    "domain": c.domain,
                    "doc_type": c.doc_type,
                    "section": c.section,
                    "is_mandatory": c.is_mandatory,
                    "text": c.text,
                    **c.extra,
                },
            )
            for c, d, s in zip(chunks, dense, sparse, strict=True)
        ]
        self.q.upsert(COLLECTION, points=points)
        return len(points)

    def search(
        self,
        ctx: TenantContext,
        domain: str,
        query: str,
        limit: int = 20,
        include_org_shared: bool = False,
    ) -> list[dict]:
        from qdrant_client.http import models as m

        flt = qdrant_tenant_filter(ctx, domain, include_org_shared=include_org_shared)  # raises if missing
        d = next(iter(self._dense.embed([query]))).tolist()
        s = next(iter(self._sparse.embed([query])))
        res = self.q.query_points(
            COLLECTION,
            prefetch=[
                m.Prefetch(query=d, using="dense", filter=flt, limit=limit * 2),
                m.Prefetch(
                    query=m.SparseVector(indices=s.indices.tolist(), values=s.values.tolist()),
                    using="bm25",
                    filter=flt,
                    limit=limit * 2,
                ),
            ],
            query=m.FusionQuery(fusion=m.Fusion.RRF),
            limit=limit,
            with_payload=True,
        )
        return [{"id": str(p.id), "score": p.score, **p.payload} for p in res.points]
