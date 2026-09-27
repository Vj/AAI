"""
Local vulnerability-intel cache: CISA KEV + FIRST EPSS. Refresh occasionally (needs internet),
then lookups are offline. The LLM never guesses exploit status; code looks it up.
"""
from __future__ import annotations

import json
import urllib.request
from functools import lru_cache
from pathlib import Path

from aai.core.config import get_settings

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cve}"


def _kev_path() -> Path:
    return get_settings().data_dir / "intel" / "kev.json"


def refresh_kev() -> int:
    p = _kev_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(KEV_URL, timeout=60) as r:  # noqa: S310 (fixed https URL)
        data = json.load(r)
    p.write_text(json.dumps(data))
    load_kev.cache_clear()
    return len(data.get("vulnerabilities", []))


@lru_cache
def load_kev() -> dict[str, dict]:
    p = _kev_path()
    if not p.exists():
        return {}
    return {v["cveID"]: v for v in json.loads(p.read_text()).get("vulnerabilities", [])}


def in_kev(cve: str) -> bool:
    return cve.upper() in load_kev()


def epss(cve: str) -> float | None:
    """Live lookup (cache results yourself if you call this in bulk)."""
    try:
        with urllib.request.urlopen(EPSS_URL.format(cve=cve.upper()), timeout=20) as r:  # noqa: S310
            rows = json.load(r).get("data", [])
        return float(rows[0]["epss"]) if rows else None
    except Exception:
        return None
