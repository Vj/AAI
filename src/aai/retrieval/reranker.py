"""Cross-encoder reranker on CPU (keeps the GPU free for the LLM). Needs the `retrieval` extra."""
from __future__ import annotations

from functools import lru_cache

MODEL = "BAAI/bge-reranker-base"   # check fastembed's supported list; swap freely


@lru_cache
def _encoder():
    from fastembed.rerank.cross_encoder import TextCrossEncoder
    return TextCrossEncoder(model_name=MODEL)


def rerank(query: str, hits: list[dict], top_k: int = 6) -> list[dict]:
    if not hits:
        return []
    scores = list(_encoder().rerank(query, [h["text"] for h in hits]))
    ranked = sorted(zip(hits, scores, strict=True), key=lambda t: -t[1])
    return [{**h, "rerank_score": float(s)} for h, s in ranked[:top_k]]
