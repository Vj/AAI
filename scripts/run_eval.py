"""Run the golden set and write results to data/outputs/eval/.
Usage: python scripts/run_eval.py [--live] [--tag MODEL_TAG] [--compare BASELINE_JSON] [--all-agents]"""

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from aai.core.eval_ops import compare_eval_runs, run_all_agent_evals, run_golden_suite  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="Use live local LiteLLM/Ollama model")
    ap.add_argument("--tag", default="", help="Label for this eval run (e.g. qwen2.5-14b)")
    ap.add_argument("--compare", type=Path, default=None, help="Baseline eval run JSON/JSONL to gate against")
    ap.add_argument(
        "--all-agents",
        action="store_true",
        help="Run golden & security checks across all 7 specialized agents",
    )
    ap.add_argument(
        "--no-security", action="store_true", help="Skip negative security gates with --all-agents"
    )
    args = ap.parse_args()

    if args.all_agents:
        report, report_path = run_all_agent_evals(
            live=args.live, tag=args.tag, include_security=not args.no_security
        )
    else:
        report, report_path = run_golden_suite(live=args.live, tag=args.tag)

    for r in report["results"]:
        prefix = f"[{r['agent']}] " if "agent" in r else ""
        print(
            ("PASS " if r["pass"] else "FAIL ") + prefix + r["case"],
            *r["failures"],
            sep="\n   " if r["failures"] else "",
        )
    print(f"\n{report['passed']}/{report['total']} passed ({report['mode']} -> {report_path.name})")

    exit_code = 0 if report["passed"] == report["total"] else 1
    if args.compare is not None:
        cmp_res = compare_eval_runs(args.compare, report_path)
        print(
            f"Regression gate vs {args.compare.name}: "
            f"regressions={cmp_res['regressions']}, improvements={cmp_res['improvements']}, "
            f"gate_passed={cmp_res['gate_passed']}"
        )
        if not cmp_res["gate_passed"]:
            exit_code = 1
    sys.exit(exit_code)
