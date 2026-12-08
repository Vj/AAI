"""Deterministic CVSS. The LLM proposes a vector string; this module owns the math."""

from __future__ import annotations

from aai.schemas.vapt import CVSSVector, Severity, severity_from_score


def score_vector(vector: str) -> tuple[float, Severity]:
    """Validate + score. Raises ValueError (pydantic) on a malformed vector."""
    v = CVSSVector(vector=vector)
    return v.score, v.severity


def is_valid_vector(vector: str) -> bool:
    try:
        CVSSVector(vector=vector)
        return True
    except Exception:
        return False


def band_for(score: float) -> Severity:
    return severity_from_score(score)
