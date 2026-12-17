"""Concurrent parsing and verification of identical archived evidence. No network traffic."""

import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from engine.model import Bundle, canonical
from engine.verify import assess
from scripts.evaluate import percentile, sample


def run(count, workers):
    evidence, t = sample()
    raw = canonical(evidence)

    def measured(_):
        start = time.perf_counter_ns()
        result = assess(Bundle.model_validate_json(raw), t)
        if not result.accepted:
            raise RuntimeError("unexpected hold")
        return (time.perf_counter_ns() - start) / 1e6

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        latency = list(pool.map(measured, range(count)))
    elapsed = time.perf_counter() - start
    return {
        "workers": workers,
        "bundles": len(latency),
        "bytes": len(raw),
        "seconds": round(elapsed, 3),
        "bundles_per_sec": round(count / elapsed, 2),
        "p50_ms": percentile(latency, 0.50),
        "p95_ms": percentile(latency, 0.95),
        "p99_ms": percentile(latency, 0.99),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.count <= 10000:
        parser.error("select between 1 and 10,000 trials per group")
    results = [run(args.count, n) for n in (1, 4, 8)]
    Path("reports").mkdir(exist_ok=True)
    Path("reports/scale.json").write_bytes(canonical(results) + b"\n")
    print(json.dumps(results, indent=2))
