"""Hardware resource profiling & offline model benchmarking (Section 7)."""

from __future__ import annotations

import json
import os
import platform
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path

import yaml

from aai.core.config import get_settings
from aai.core.eval_ops import check_golden_case, discover_golden_cases, run_all_agent_evals
from aai.core.llm import StubLLM, get_llm, summarize_llm_telemetry


def inspect_hardware() -> dict:
    s = get_settings()
    disk = shutil.disk_usage(s.data_dir if s.data_dir.exists() else Path.cwd())
    ram_gb: float | None = None
    try:
        import psutil  # type: ignore[import-untyped]

        ram_gb = round(psutil.virtual_memory().total / (1024**3), 2)
    except ImportError:
        if os.name == "nt":
            try:
                import ctypes

                class _MEM(ctypes.Structure):
                    _fields_ = [
                        ("dwLength", ctypes.c_ulong),
                        ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                    ]

                mem = _MEM()
                mem.dwLength = ctypes.sizeof(_MEM)
                if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                    ram_gb = round(mem.ullTotalPhys / (1024**3), 2)
            except Exception:
                ram_gb = None

    return {
        "os": platform.system(),
        "release": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "cpu_cores": os.cpu_count() or 1,
        "ram_total_gb": ram_gb,
        "disk_free_gb": round(disk.free / (1024**3), 2),
    }


def load_agent_routing() -> dict:
    s = get_settings()
    cfg = yaml.safe_load((s.configs_dir / "models.yaml").read_text(encoding="utf-8")) or {}
    return {
        "tiers": cfg.get("tiers", {}),
        "agent_routing": cfg.get("agent_routing", {}),
        "fallback_order": cfg.get("fallback_order", ["reason", "fast"]),
    }


def _render_benchmark_markdown(report: dict) -> str:
    hw = report.get("hardware", {})
    lines = [
        "# Staarken AAI Offline Benchmark Report",
        "",
        f"- **Timestamp**: `{report.get('timestamp', '')}`",
        f"- **Recommended Tier**: `{report.get('recommended_tier', 'N/A')}`",
        (
            f"- **Hardware**: {hw.get('os', '')} {hw.get('arch', '')} | "
            f"CPUs={hw.get('cpu_cores', '?')} | RAM={hw.get('ram_total_gb', '?')} GB | "
            f"Free Disk={hw.get('disk_free_gb', '?')} GB"
        ),
        "",
        "## Model Tiers",
        "| Tier | Mode | Accuracy | Passed / Total | Avg Latency (ms) |",
        "|---|---|---:|---:|---:|",
    ]
    for t in report.get("tiers", []):
        lines.append(
            f"| `{t['tier']}` | {t['mode']} | {t['accuracy_pct']}% | "
            f"{t['cases_passed']}/{t['cases_total']} | {t['avg_latency_ms']} |"
        )
    if report.get("agents"):
        lines.extend(
            [
                "",
                "## Per-Agent Routing & Eval Accuracy",
                "| Agent | Routed Tier | Passed / Total | Accuracy | Avg Latency (ms) |",
                "|---|---|---:|---:|---:|",
            ]
        )
        for a in report["agents"]:
            lines.append(
                f"| `{a['agent']}` | `{a['routed_tier']}` | {a['cases_passed']}/{a['cases_total']} | "
                f"{a['accuracy_pct']}% | {a['avg_latency_ms']} |"
            )
    return "\n".join(lines) + "\n"


def benchmark_models(live: bool = False, out_path: Path | None = None, all_agents: bool = False) -> dict:
    """Benchmark configured model tiers (and optionally all 7 agents + security gates)."""
    s = get_settings()
    routing = load_agent_routing()
    tiers = list((routing.get("tiers") or {}).keys())
    cases = discover_golden_cases()
    llm = get_llm() if live else StubLLM()

    results: list[dict] = []
    for tier in tiers:
        t0 = time.perf_counter()
        passed = 0
        for p in cases:
            case = json.loads(p.read_text(encoding="utf-8"))
            if not check_golden_case(case, llm):
                passed += 1
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        total = len(cases)
        results.append(
            {
                "tier": tier,
                "mode": "live" if live else "stub",
                "cases_total": total,
                "cases_passed": passed,
                "accuracy_pct": round((passed / total) * 100.0, 1) if total else 0.0,
                "total_latency_ms": elapsed_ms,
                "avg_latency_ms": round(elapsed_ms / total, 2) if total else 0.0,
            }
        )

    agent_rows: list[dict] = []
    if all_agents:
        eval_rep, _ = run_all_agent_evals(live=live, include_security=True)
        grouped: dict[str, list[dict]] = {}
        for row in eval_rep["results"]:
            grouped.setdefault(row["agent"], []).append(row)
        agent_routing = routing.get("agent_routing") or {}
        for ag, rows in grouped.items():
            total = len(rows)
            passed = sum(1 for r in rows if r["pass"])
            tot_lat = round(sum(float(r.get("latency_ms", 0.0)) for r in rows), 2)
            agent_rows.append(
                {
                    "agent": ag,
                    "routed_tier": agent_routing.get(ag, "deterministic" if ag == "security" else "reason"),
                    "cases_total": total,
                    "cases_passed": passed,
                    "accuracy_pct": round((passed / total) * 100.0, 1) if total else 0.0,
                    "avg_latency_ms": round(tot_lat / total, 2) if total else 0.0,
                }
            )

    # Recommend highest-accuracy, then lowest-latency tier (never assume biggest == best)
    ranked = sorted(results, key=lambda r: (-r["accuracy_pct"], r["avg_latency_ms"]))
    target = out_path or (s.data_dir / "outputs" / "eval" / f"benchmark_{int(time.time())}.json")
    md_target = target.with_suffix(".md")
    report = {
        "timestamp": datetime.now(UTC).isoformat(),
        "hardware": inspect_hardware(),
        "recommended_tier": ranked[0]["tier"] if ranked else None,
        "agent_routing": routing.get("agent_routing", {}),
        "fallback_order": routing.get("fallback_order", []),
        "tiers": results,
        "agents": agent_rows,
        "llm_telemetry": summarize_llm_telemetry(),
        "markdown_report": str(md_target),
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_target.write_text(_render_benchmark_markdown(report), encoding="utf-8")
    return report
