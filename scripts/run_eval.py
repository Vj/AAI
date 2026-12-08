"""Run the golden set and write results to data/outputs/eval/. Usage: python scripts/run_eval.py [--live]"""
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

from aai.core.llm import StubLLM, get_llm  # noqa: E402
from tests.eval.test_golden_vapt import CASES, check_case  # noqa: E402

if __name__ == "__main__":
    live = "--live" in sys.argv
    llm = get_llm() if live else StubLLM()
    results, t0 = [], time.time()
    for p in CASES:
        case = json.loads(p.read_text(encoding="utf-8"))
        fails = check_case(case, llm)
        results.append({"case": case.get("name", p.stem), "pass": not fails, "failures": fails})
        print(("PASS " if not fails else "FAIL ") + results[-1]["case"], *fails, sep="\n   " if fails else "")
    passed = sum(r["pass"] for r in results)
    out = ROOT / "data" / "outputs" / "eval"
    out.mkdir(parents=True, exist_ok=True)
    (out / f"run_{int(t0)}.jsonl").write_text("\n".join(json.dumps(r) for r in results), encoding="utf-8")
    print(f"\n{passed}/{len(results)} passed ({'live model' if live else 'offline stub'})")
    sys.exit(0 if passed == len(results) else 1)
