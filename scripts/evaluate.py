"""Offline engine benchmark. Labels are used only for scoring."""

import json
import sys
from dataclasses import asdict
from pathlib import Path
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from engine.metrics import confusion, percentile  # noqa: E402
from engine.models import BenchmarkDataset  # noqa: E402
from engine.policy import PolicyEngine  # noqa: E402
from engine.report import sarif  # noqa: E402


def run():
    cases = BenchmarkDataset.model_validate_json(
        (ROOT / "fixtures/benchmark_data.json").read_bytes()
    ).cases
    engine = PolicyEngine()
    decisions = [(c.id, engine.evaluate(c.request, c.context)) for c in cases]
    cm = confusion(
        [c.label == "block" for c in cases], [d.verdict != "allow" for _, d in decisions]
    )
    times = []
    for _ in range(100):
        for c in cases:
            start = perf_counter_ns()
            engine.evaluate(c.request, c.context)
            times.append((perf_counter_ns() - start) / 1000)
    return {
        "cases": cm.total,
        **asdict(cm),
        "precision": cm.precision,
        "recall": cm.recall,
        "f1": cm.f1,
        "samples": len(times),
        "p95_us": round(percentile(times, 95), 3),
    }, decisions


if __name__ == "__main__":
    scores, results = run()
    out = ROOT / "reports"
    out.mkdir(exist_ok=True)
    for file, data in [
        ("metrics.json", scores),
        ("benchmark.sarif", sarif("epsilon-turnstile", results)),
        ("decisions.json", {k: v.model_dump(mode="json") for k, v in results}),
    ]:
        (out / file).write_text(json.dumps(data, indent=2), encoding="utf8")
    print(json.dumps(scores))
    sys.exit(int(bool(scores["fp"] or scores["fn"] or scores["cases"] != 20)))
