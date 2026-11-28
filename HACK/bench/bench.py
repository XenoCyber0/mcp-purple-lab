"""Benchmark the tree as it stands. Writes HACK/bench/<label>.json."""
import glob
import json
import os
import platform
import statistics
import subprocess
import sys
import time
import timeit

LABEL = sys.argv[1] if len(sys.argv) > 1 else "baseline_v2.0.0"
REPO = os.getcwd()
PY = sys.executable

sys.path.insert(0, "lab")
import evaluate  # noqa: E402
from trace import read_trace  # noqa: E402


def med(fn, n=3):
    xs = []
    for _ in range(n):
        t = time.perf_counter()
        fn()
        xs.append(time.perf_counter() - t)
    return statistics.median(xs)


subprocess.run([PY, "lab/summary.py"], capture_output=True)
traces = glob.glob("out/*.trace.jsonl")
biggest = max(traces, key=lambda p: len(read_trace(p)))
entries = read_trace(biggest)
rules = evaluate.load_rules("lab/rules")

iterations = 2000
engine_us = timeit.timeit(
    lambda: evaluate.evaluate_all(rules, entries), number=iterations
) * 1e6 / iterations

matrix_s = med(lambda: subprocess.run([PY, "lab/summary.py"], capture_output=True))
scenarios = {}
for path in sorted(glob.glob("lab/scenarios/*.yaml")):
    scenarios[os.path.basename(path)] = round(
        med(lambda p=path: subprocess.run([PY, "lab/run.py", p], capture_output=True), 3), 3
    )

payload = {
    "schema": "mcp-purple-lab.bench/1",
    "label": LABEL,
    "commit": subprocess.run(
        ["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True
    ).stdout.strip(),
    "platform": platform.platform(),
    "python": platform.python_version(),
    "trace": os.path.basename(biggest),
    "trace_lines": len(entries),
    "rules": len(rules),
    "engine_us_per_eval": round(engine_us, 2),
    "engine_us_per_line": round(engine_us / len(entries), 3),
    "matrix_s": round(matrix_s, 3),
    "scenarios_s": scenarios,
}
with open(os.path.join("HACK", "bench", LABEL + ".json"), "w", encoding="utf-8") as fh:
    json.dump(payload, fh, indent=2, sort_keys=False)
    fh.write("\n")
print(json.dumps(payload, indent=2))
