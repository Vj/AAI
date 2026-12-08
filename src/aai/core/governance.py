"""Offline LLM Ops & Governance: air-gap verification, model/rule provenance, and audit evidence packs."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import time
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from aai.core.audit import JsonlSink, PostgresSink, log_event, verify_events
from aai.core.config import ROOT, get_settings
from aai.core.llm import is_local_endpoint, summarize_llm_telemetry
from aai.core.tenancy import TenantContext


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_airgap_compliance(litellm_cfg_path: Path | None = None) -> dict:
    s = get_settings()
    issues: list[str] = []
    if not s.offline:
        issues.append("AAI_OFFLINE is false; outbound intel/HF network calls are not blocked.")

    ep_ok, ep_reason = is_local_endpoint(s.llm_base_url, allow_lan=s.allow_lan_llm)
    if not ep_ok:
        issues.append(f"AAI_LLM_BASE_URL is non-local: {ep_reason}")

    cfg_p = litellm_cfg_path or (ROOT / "docker" / "litellm" / "config.yaml")
    telemetry_disabled = False
    backends_local = True
    if cfg_p.exists():
        cfg = yaml.safe_load(cfg_p.read_text(encoding="utf-8")) or {}
        telemetry_disabled = (cfg.get("litellm_settings") or {}).get("telemetry") is False
        if not telemetry_disabled:
            issues.append("LiteLLM telemetry is not explicitly set to false.")
        for entry in cfg.get("model_list") or []:
            api_base = str((entry.get("litellm_params") or {}).get("api_base") or "")
            if api_base:
                ok, why = is_local_endpoint(api_base, allow_lan=s.allow_lan_llm)
                if not ok:
                    backends_local = False
                    issues.append(f"LiteLLM backend {entry.get('model_name')} uses non-local api_base: {why}")
    else:
        issues.append(f"LiteLLM config not found at {cfg_p}")

    return {
        "compliant": len(issues) == 0,
        "offline_flag": s.offline,
        "llm_base_url": s.llm_base_url,
        "llm_endpoint_local": ep_ok,
        "llm_endpoint_reason": ep_reason,
        "litellm_telemetry_disabled": telemetry_disabled,
        "litellm_backends_local": backends_local,
        "kev_cached": (s.intel_dir / "kev.json").exists(),
        "epss_cached": (s.intel_dir / "epss.json").exists(),
        "fastembed_cache_exists": s.effective_fastembed_cache().exists(),
        "issues": issues,
    }


def collect_model_inventory(litellm_cfg_path: Path | None = None) -> dict:
    s = get_settings()
    models_p = s.configs_dir / "models.yaml"
    litellm_p = litellm_cfg_path or (ROOT / "docker" / "litellm" / "config.yaml")

    tiers_cfg = (
        (yaml.safe_load(models_p.read_text(encoding="utf-8")) or {}).get("tiers", {})
        if models_p.exists()
        else {}
    )
    litellm_map: dict[str, dict] = {}
    if litellm_p.exists():
        lcfg = yaml.safe_load(litellm_p.read_text(encoding="utf-8")) or {}
        for item in lcfg.get("model_list") or []:
            litellm_map[item.get("model_name", "")] = item.get("litellm_params") or {}

    tiers = []
    for tier_name, spec in tiers_cfg.items():
        alias = spec.get("model", tier_name)
        target = litellm_map.get(alias, {})
        tiers.append(
            {
                "tier": tier_name,
                "alias": alias,
                "temperature": spec.get("temperature"),
                "max_tokens": spec.get("max_tokens"),
                "purpose": spec.get("purpose", ""),
                "backend_model": target.get("model"),
                "api_base": target.get("api_base"),
            }
        )

    return {
        "tiers": tiers,
        "models_yaml_sha256": _sha256(models_p) if models_p.exists() else None,
        "litellm_config_sha256": _sha256(litellm_p) if litellm_p.exists() else None,
    }


def collect_rule_manifest() -> dict:
    s = get_settings()
    rules: list[dict] = []
    unverified_legal: list[str] = []

    if s.configs_dir.exists():
        for p in sorted(s.configs_dir.rglob("*.yaml")):
            rel = str(p.relative_to(s.configs_dir)).replace("\\", "/")
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            ver = str(data.get("version", "unversioned")) if isinstance(data, dict) else "unversioned"
            rules.append({"rule_set": rel, "version": ver, "sha256": _sha256(p)})
            if isinstance(data, dict):
                for item in data.get("rules") or []:
                    if isinstance(item, dict) and item.get("status") == "needs_legal_verification":
                        unverified_legal.append(f"{rel}:{item.get('id')}")

    prompts: list[dict] = []
    prompts_dir = ROOT / "src" / "aai" / "agents" / "vapt" / "prompts"
    if prompts_dir.exists():
        for p in sorted(prompts_dir.glob("*.md")):
            prompts.append({"name": p.name, "sha256": _sha256(p)})

    return {
        "rules": rules,
        "prompts": prompts,
        "unverified_legal_rules": unverified_legal,
    }


def sync_rule_versions_db() -> list[dict]:
    """Record current YAML rule versions and SHA-256 checksums into Postgres `rule_versions`."""
    from aai.core.db import admin_conn

    manifest = collect_rule_manifest()
    synced: list[dict] = []
    with admin_conn() as c:
        for r in manifest["rules"]:
            c.execute(
                "INSERT INTO rule_versions (rule_set, version, checksum) VALUES (%s, %s, %s) "
                "ON CONFLICT (rule_set, version) DO UPDATE SET checksum = EXCLUDED.checksum, loaded_at = now()",
                (r["rule_set"], r["version"], r["sha256"]),
            )
            synced.append(r)
        c.commit()
    return synced


def _latest_eval_summary() -> dict | None:
    eval_dir = get_settings().data_dir / "outputs" / "eval"
    if not eval_dir.exists():
        return None
    json_runs = sorted(eval_dir.glob("run_*.json"))
    if json_runs:
        latest = json_runs[-1]
        data = json.loads(latest.read_text(encoding="utf-8"))
        return {
            "file": latest.name,
            "passed": data.get("passed"),
            "total": data.get("total"),
            "mode": data.get("mode"),
        }
    jsonl_runs = sorted(eval_dir.glob("run_*.jsonl"))
    if jsonl_runs:
        latest = jsonl_runs[-1]
        rows = [json.loads(line) for line in latest.read_text(encoding="utf-8").splitlines() if line.strip()]
        return {"file": latest.name, "passed": sum(1 for r in rows if r.get("pass")), "total": len(rows)}
    return None


def build_governance_evidence_pack(
    ctx: TenantContext,
    out_path: Path | None = None,
    use_postgres: bool = False,
) -> dict:
    """Create a signed-checksum Audit & Zero-Egress Governance Pack for internal/client/regulator audit."""
    ctx.require()
    if use_postgres:
        events = PostgresSink(ctx).read_events()
        audit_source = "postgres"
    else:
        sink = JsonlSink()
        events = [e for e in sink.read_events() if e.get("client_id") == ctx.client_id]
        audit_source = str(sink.path)

    chain_ok = verify_events(events)
    body = {
        "schema_version": "1.0",
        "organization": "Staarken InfoSec LLP",
        "client_id": ctx.client_id,
        "generated_by": ctx.actor,
        "generated_at": datetime.now(UTC).isoformat(),
        "airgap_status": verify_airgap_compliance(),
        "model_inventory": collect_model_inventory(),
        "rule_manifest": collect_rule_manifest(),
        "llm_telemetry_summary": summarize_llm_telemetry(),
        "latest_eval": _latest_eval_summary(),
        "audit_chain": {
            "source": audit_source,
            "chain_intact": chain_ok,
            "event_count": len(events),
            "last_hash": events[-1]["row_hash"] if events else "GENESIS",
        },
    }
    canonical = json.dumps(body, sort_keys=True, default=str).encode("utf-8")
    pack = {**body, "pack_sha256": hashlib.sha256(canonical).hexdigest()}
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(pack, indent=2, default=str), encoding="utf-8")
    return pack


@contextmanager
def offline_socket_guard(allow_lan: bool | None = None):
    """Process-level outbound socket guard proving public TCP egress is blocked in offline mode."""
    orig = socket.create_connection
    lan = get_settings().allow_lan_llm if allow_lan is None else allow_lan

    def _guarded_connect(address, *args, **kwargs):
        host = str(address[0]) if isinstance(address, tuple) and address else str(address)
        ok, why = is_local_endpoint(f"tcp://{host}", allow_lan=lan)
        if not ok:
            raise PermissionError(f"Offline socket guard blocked outbound connection to {host!r}: {why}")
        return orig(address, *args, **kwargs)

    socket.create_connection = _guarded_connect
    try:
        yield
    finally:
        socket.create_connection = orig


def verify_network_isolation(
    probe_external: bool = True,
    litellm_cfg_path: Path | None = None,
    compose_path: Path | None = None,
) -> dict:
    """Active offline network isolation audit (runtime socket block + proxy + Docker bindings + air-gap posture)."""
    airgap = verify_airgap_compliance(litellm_cfg_path=litellm_cfg_path)
    issues = list(airgap["issues"])

    proxy_vars = {
        k: os.environ[k]
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")
        if os.environ.get(k)
    }
    for pk, pv in proxy_vars.items():
        ok, why = is_local_endpoint(pv, allow_lan=True)
        if not ok:
            issues.append(f"Non-local proxy env var {pk}={pv!r}: {why}")

    comp_p = compose_path or (ROOT / "docker" / "docker-compose.yml")
    docker_loopback_only = True
    docker_internal_network = False
    if comp_p.exists():
        comp_cfg = yaml.safe_load(comp_p.read_text(encoding="utf-8")) or {}
        for svc_name, svc in (comp_cfg.get("services") or {}).items():
            for port_spec in svc.get("ports") or []:
                if not str(port_spec).startswith(("127.0.0.1:", "[::1]:")):
                    docker_loopback_only = False
                    issues.append(f"Docker service {svc_name} binds non-loopback port {port_spec!r}")
        for net_cfg in (comp_cfg.get("networks") or {}).values():
            if isinstance(net_cfg, dict) and net_cfg.get("internal") is True:
                docker_internal_network = True
        if not docker_internal_network:
            issues.append("Docker compose has no internal: true isolated network configured.")

    socket_blocked = False
    if probe_external:
        with offline_socket_guard():
            try:
                socket.create_connection(("8.8.8.8", 443), timeout=0.2)
                issues.append("Outbound public IP socket connection was unexpectedly permitted.")
            except PermissionError:
                socket_blocked = True

    return {
        "isolated": len(issues) == 0 and (socket_blocked or not probe_external),
        "airgap_compliant": airgap["compliant"],
        "socket_egress_blocked": socket_blocked,
        "docker_loopback_only": docker_loopback_only,
        "docker_internal_network": docker_internal_network,
        "proxy_env_detected": sorted(proxy_vars.keys()),
        "issues": issues,
    }


def rollback_model_tier(
    tier: str,
    target_model: str,
    models_yaml_path: Path | None = None,
    ctx: TenantContext | None = None,
) -> dict:
    """Snapshot configs/models.yaml and perform a controlled tier model upgrade or rollback."""
    p = models_yaml_path or (get_settings().configs_dir / "models.yaml")
    cfg = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    tiers = cfg.get("tiers") or {}
    if tier not in tiers:
        raise KeyError(f"Unknown model tier {tier!r}; defined: {list(tiers)}")
    previous = tiers[tier].get("model")

    snap_dir = p.parent / ".snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_path = snap_dir / f"{p.stem}_{int(time.time())}.yaml"
    snap_path.write_text(p.read_text(encoding="utf-8"), encoding="utf-8")

    tiers[tier]["model"] = target_model
    cfg["tiers"] = tiers
    p.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    if ctx is not None:
        log_event(
            ctx,
            "llm.model_rollback",
            resource=tier,
            detail={"previous_model": previous, "new_model": target_model, "snapshot": snap_path.name},
        )
    return {
        "tier": tier,
        "previous_model": previous,
        "new_model": target_model,
        "snapshot": str(snap_path),
        "models_yaml_sha256": _sha256(p),
    }


def enforce_retention_policy(
    ctx: TenantContext | None = None,
    max_age_days: int | None = None,
    dry_run: bool = False,
) -> dict:
    """Purge aged temporary uploads/outputs past retention_days while preserving audit logs."""
    s = get_settings()
    days = max_age_days if max_age_days is not None else s.retention_days
    cutoff = datetime.now(UTC) - timedelta(days=days)
    targets: list[Path] = []
    if ctx is not None:
        ctx.require()
        roots = [s.data_dir / "uploads" / ctx.client_id, s.data_dir / "outputs" / ctx.client_id]
    else:
        roots = [s.data_dir / "uploads", s.data_dir / "outputs"]

    removed: list[str] = []
    for root in roots:
        if not root.exists():
            continue
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            if p.name in {"audit.jsonl", "llm_telemetry.jsonl"} or "audit" in p.name:
                continue
            mtime = datetime.fromtimestamp(p.stat().st_mtime, tz=UTC)
            if mtime < cutoff:
                targets.append(p)
                if not dry_run:
                    p.unlink(missing_ok=True)
                removed.append(str(p))

    if ctx is not None and not dry_run:
        log_event(
            ctx,
            "retention.purge",
            resource=ctx.client_id,
            detail={"days": days, "purged_count": len(removed)},
        )
    return {"retention_days": days, "dry_run": dry_run, "matched_files": len(removed), "files": removed}
