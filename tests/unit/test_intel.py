import hashlib
import json
import zipfile

import pytest

from aai.agents.vapt.enrich import enrich_finding
from aai.agents.vapt.library import FindingLibrary
from aai.core.config import get_settings
from aai.core.llm import StubLLM
from aai.schemas.vapt import Asset, RawFinding, SourceTool
from aai.scoring import intel


def _reset_caches():
    get_settings.cache_clear()
    intel.load_kev.cache_clear()
    intel.load_epss.cache_clear()


def test_offline_mode_blocks_online_kev_refresh(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_OFFLINE", "true")
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path))
    _reset_caches()
    try:
        with pytest.raises(RuntimeError, match="offline mode"):
            intel.refresh_kev()
    finally:
        _reset_caches()


def test_import_bundle_and_offline_enrichment(monkeypatch, tmp_path):
    monkeypatch.setenv("AAI_OFFLINE", "true")
    monkeypatch.setenv("AAI_DATA_DIR", str(tmp_path))
    _reset_caches()
    try:
        kev_bytes = json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": "CVE-2024-9999",
                        "knownRansomwareCampaignUse": "Known",
                        "dueDate": "2026-10-01",
                    }
                ]
            }
        ).encode("utf-8")
        epss_bytes = b"#model_version:v2025.03.14\ncve,epss,percentile\nCVE-2024-9999,0.9412,0.999\n"
        manifest = (
            f"{hashlib.sha256(kev_bytes).hexdigest()}  kev.json\n"
            f"{hashlib.sha256(epss_bytes).hexdigest()}  epss.csv\n"
        ).encode()
        bundle = tmp_path / "intel.zip"
        with zipfile.ZipFile(bundle, "w") as zf:
            zf.writestr("kev.json", kev_bytes)
            zf.writestr("epss.csv", epss_bytes)
            zf.writestr("manifest.sha256", manifest)

        res = intel.import_bundle(bundle)
        assert res == {"kev": 1, "epss": 1}
        assert intel.in_kev("cve-2024-9999")
        assert intel.epss("CVE-2024-9999") == pytest.approx(0.9412)
        looked = intel.lookup_cve_intel(["CVE-2024-9999"])
        assert looked[0]["known_ransomware_use"] == "Known"

        raw = RawFinding(
            source_tool=SourceTool.NESSUS,
            title="Critical Server RCE",
            assets=[Asset(identifier="10.0.0.10")],
            cve=["CVE-2024-9999"],
        )
        _, notes = enrich_finding(raw, FindingLibrary.load().match(raw), StubLLM())
        assert any("CISA KEV" in n for n in notes)
    finally:
        _reset_caches()


def test_import_bundle_rejects_bad_checksum(tmp_path):
    bundle = tmp_path / "bad.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.writestr("kev.json", json.dumps({"vulnerabilities": []}))
        zf.writestr("manifest.sha256", f"{'0' * 64}  kev.json\n")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        intel.import_bundle(bundle)
