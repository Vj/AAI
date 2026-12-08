"""
Local vulnerability-intel cache: CISA KEV + FIRST EPSS.
Designed for offline/air-gapped operation: bulk-import signed intel files via `import_bundle()`
or `import_kev_file()` / `import_epss_file()`. Outbound calls are blocked when `AAI_OFFLINE=true`.
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import tarfile
import tempfile
import urllib.request
import zipfile
from functools import lru_cache
from pathlib import Path

from aai.core.config import get_settings

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={cve}"


def _kev_path() -> Path:
    return get_settings().intel_dir / "kev.json"


def _epss_path() -> Path:
    return get_settings().intel_dir / "epss.json"


def _require_online(force_online: bool, action: str) -> None:
    if get_settings().offline and not force_online:
        raise RuntimeError(
            f"Cannot {action}: offline mode is enabled (AAI_OFFLINE=true). "
            "Use 'aai intel import' with an offline bundle or pass --online on a staging host."
        )


def import_kev_file(src: str | Path) -> int:
    """Import a downloaded CISA KEV JSON file into the local cache."""
    raw = json.loads(Path(src).read_text(encoding="utf-8"))
    vulns = raw.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ValueError("Invalid KEV JSON: missing 'vulnerabilities' list")
    dest = _kev_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(raw), encoding="utf-8")
    load_kev.cache_clear()
    return len(vulns)


def import_epss_file(src: str | Path) -> int:
    """Import FIRST EPSS data (.csv, .csv.gz, or .json) into the local offline cache."""
    p = Path(src)
    scores: dict[str, float] = {}
    name = p.name.lower()
    if name.endswith(".json"):
        raw = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("data"), list):
            for row in raw["data"]:
                if "cve" in row and "epss" in row:
                    scores[str(row["cve"]).upper()] = float(row["epss"])
        elif isinstance(raw, dict):
            for k, v in raw.items():
                if str(k).upper().startswith("CVE-"):
                    scores[str(k).upper()] = float(v)
        else:
            raise ValueError("Unsupported EPSS JSON format")
    else:
        opener = gzip.open if name.endswith(".gz") else Path.open
        with opener(p, "rt", encoding="utf-8", errors="replace") as f:
            lines = (line for line in f if not line.startswith("#"))
            reader = csv.DictReader(lines)
            for row in reader:
                cve = (row.get("cve") or "").strip().upper()
                val = row.get("epss")
                if cve.startswith("CVE-") and val is not None:
                    scores[cve] = float(val)
    if not scores:
        raise ValueError(f"No EPSS scores parsed from {p.name}")
    dest = _epss_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(scores), encoding="utf-8")
    load_epss.cache_clear()
    return len(scores)


def _verify_manifest(root: Path) -> None:
    manifest = root / "manifest.sha256"
    if not manifest.exists():
        return
    for line in manifest.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        expected, rel = line.split(None, 1)
        rel = rel.lstrip("*").strip()
        target = (root / rel).resolve()
        if not target.is_relative_to(root.resolve()) or not target.is_file():
            raise ValueError(f"Manifest entry missing or outside bundle: {rel}")
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual.lower() != expected.lower():
            raise ValueError(f"SHA-256 mismatch for {rel}")


def import_bundle(bundle_path: str | Path) -> dict[str, int]:
    """Safely extract and import an offline KEV/EPSS bundle (.zip, .tar.gz, .tgz, or directory)."""
    p = Path(bundle_path)
    counts: dict[str, int] = {}
    if p.is_dir():
        _verify_manifest(p)
        return _import_from_dir(p)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lname = p.name.lower()
        if lname.endswith(".zip"):
            with zipfile.ZipFile(p) as zf:
                for info in zf.infolist():
                    dest = (root / info.filename).resolve()
                    if not dest.is_relative_to(root.resolve()):
                        raise ValueError(f"Unsafe path in zip: {info.filename}")
                zf.extractall(root)
        elif lname.endswith((".tar.gz", ".tgz")):
            with tarfile.open(p, "r:gz") as tf:
                for member in tf.getmembers():
                    dest = (root / member.name).resolve()
                    if not dest.is_relative_to(root.resolve()):
                        raise ValueError(f"Unsafe path in tar: {member.name}")
                tf.extractall(root, filter="data")
        else:
            raise ValueError(f"Unsupported bundle format: {p.name}")
        _verify_manifest(root)
        counts = _import_from_dir(root)
    return counts


def _import_from_dir(root: Path) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        lname = f.name.lower()
        if "kev" in lname and lname.endswith(".json"):
            counts["kev"] = import_kev_file(f)
        elif "epss" in lname and lname.endswith((".json", ".csv", ".csv.gz")):
            counts["epss"] = import_epss_file(f)
    if not counts:
        raise ValueError("No kev*.json or epss*.(json|csv|csv.gz) files found in bundle")
    return counts


def refresh_kev(force_online: bool = False) -> int:
    _require_online(force_online, "download CISA KEV")
    p = _kev_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(KEV_URL, timeout=60) as r:  # noqa: S310 (fixed https URL)
        data = json.load(r)
    p.write_text(json.dumps(data), encoding="utf-8")
    load_kev.cache_clear()
    return len(data.get("vulnerabilities", []))


@lru_cache
def load_kev() -> dict[str, dict]:
    p = _kev_path()
    if not p.exists():
        return {}
    return {
        str(v["cveID"]).upper(): v
        for v in json.loads(p.read_text(encoding="utf-8")).get("vulnerabilities", [])
        if "cveID" in v
    }


@lru_cache
def load_epss() -> dict[str, float]:
    p = _epss_path()
    if not p.exists():
        return {}
    raw = json.loads(p.read_text(encoding="utf-8"))
    return {str(k).upper(): float(v) for k, v in raw.items()}


def in_kev(cve: str) -> bool:
    return cve.upper() in load_kev()


def kev_entry(cve: str) -> dict | None:
    return load_kev().get(cve.upper())


def epss(cve: str, allow_online: bool = False) -> float | None:
    """Offline cache lookup first; live API only when explicitly permitted and not in offline mode."""
    key = cve.upper()
    cached = load_epss().get(key)
    if cached is not None:
        return cached
    if get_settings().offline or not allow_online:
        return None
    try:
        with urllib.request.urlopen(EPSS_URL.format(cve=key), timeout=20) as r:  # noqa: S310
            rows = json.load(io.TextIOWrapper(r, encoding="utf-8")).get("data", [])
        return float(rows[0]["epss"]) if rows else None
    except Exception:
        return None


def lookup_cve_intel(cves: list[str] | None, allow_online: bool = False) -> list[dict]:
    """Return deterministic offline KEV + EPSS enrichment records for a list of CVEs."""
    out: list[dict] = []
    for cve in sorted({c.upper() for c in (cves or [])}):
        k = kev_entry(cve)
        out.append(
            {
                "cve": cve,
                "in_kev": k is not None,
                "epss": epss(cve, allow_online=allow_online),
                "known_ransomware_use": k.get("knownRansomwareCampaignUse") if k else None,
                "kev_due_date": k.get("dueDate") if k else None,
            }
        )
    return out
