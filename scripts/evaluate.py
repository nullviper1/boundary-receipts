"""Time the verifier only. Labels and fixture construction stay outside the clock."""

import json
import math
import statistics
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from engine.model import Bundle, Trust, canonical, digest, public, sign
from engine.verify import assess, sarif

ROOT = Path(__file__).resolve().parents[1]


def sample():
    base = ROOT / "examples"
    return (
        Bundle.model_validate_json((base / "evidence.json").read_bytes()),
        Trust.model_validate_json((base / "trust.json").read_bytes()),
    )


def variant(b, t, edit, i):
    """Offline variations of non-sensitive log delivery. Never contact a service."""
    b = b.model_copy(deep=True)
    streams = b.requests, b.observations, b.receipts, b.snapshots
    if edit == "none":
        pass
    elif edit == "reverse":
        for x in streams:
            x.reverse()
    elif edit == "rotate":
        for n, x in enumerate(streams):
            x[:] = x[n:] + x[:n]
    elif edit == "duplicate":
        b.receipts.append(b.receipts[i])
    elif edit == "dup_state":
        b.snapshots.insert(0, b.snapshots[i])
    elif edit == "mirror":
        for x in streams:
            x.extend(x.copy())
    elif edit == "empty":
        for x in streams:
            x.clear()
    elif edit.startswith("drop_"):
        streams[["request", "observation", "receipt", "snapshot"].index(edit[5:])].pop(i)
    elif edit == "no_positive":
        b.receipts.pop(i // 3 * 3 + 1)
    elif edit == "key_change":
        t = t.model_copy(update={"resource": public(Ed25519PrivateKey.generate())})
    elif edit in {"damaged", "disagree"}:
        bad = b.receipts[i].model_copy(update={"signature": "0" * 128})
        if edit == "damaged":
            b.receipts[i] = bad
        else:
            b.receipts.append(bad)
    elif edit == "lag":
        observer = Ed25519PrivateKey.generate()
        t = t.model_copy(update={"observer": public(observer)})
        row = b.snapshots[i].body
        b.snapshots[i] = sign(
            row.model_copy(update={"after": row.before, "end_rows": row.start_rows}), observer
        )
        b.snapshots[:] = [sign(x.body, observer) for x in b.snapshots]
    elif edit in {"timeout", "error", "link"}:
        # New fixture signers attest a simulated delivery status. No live grants are involved.
        a, r = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        t = t.model_copy(update={"agent": public(a), "resource": public(r)})
        for j, q in enumerate(b.requests):
            b.requests[j] = sign(q.body, a)
            request = digest(b.requests[j])
            b.receipts[j] = sign(b.receipts[j].body.model_copy(update={"request": request}), r)
            changes = {"request": request, "response": digest(b.receipts[j])}
            if j == i:
                if edit == "link":
                    changes["response"] = None
                else:
                    changes.update(response=None, decision=edit, reason="no_response", output=None)
            b.observations[j] = sign(b.observations[j].body.model_copy(update=changes), a)
    else:
        raise ValueError("unknown edit")
    return Bundle.model_validate_json(canonical(b)), t


def percentile(times, p):
    return round(sorted(times)[math.ceil(p * len(times)) - 1], 3)


def benchmark(rounds=5):
    cases = json.loads((ROOT / "fixtures/benchmark_data.json").read_bytes())
    base = sample()
    inputs = [variant(*base, c["edit"], c["index"]) for c in cases]
    counts = {"tp": 0, "tn": 0, "fp": 0, "fn": 0}
    elapsed = []
    mismatches = []
    findings = []
    for n in range(rounds):
        for case, args in zip(cases, inputs, strict=True):
            t = time.perf_counter_ns()
            report = assess(*args)
            elapsed.append((time.perf_counter_ns() - t) / 1e6)
            if (
                report.checks[case["index"]].outcome != case["outcome"]
                or case["hold"] == report.accepted
            ):
                mismatches.append(case["id"])
            if n == 0:
                counts[
                    {
                        (True, True): "tp",
                        (False, False): "tn",
                        (True, False): "fn",
                        (False, True): "fp",
                    }[case["hold"], not report.accepted]
                ] += 1
                if not report.accepted:
                    findings.append(report)
    tp = counts["tp"]
    precision = tp / max(1, tp + counts["fp"])
    recall = tp / max(1, tp + counts["fn"])
    return {
        "cases": len(cases),
        "passes": rounds,
        **counts,
        "precision": precision,
        "recall": recall,
        "f1": 2 * precision * recall / (precision + recall or 1),
        "p50_ms": round(statistics.median(elapsed), 3),
        "p95_ms": percentile(elapsed, 0.95),
        "mismatches": mismatches,
    }, sarif(findings)


if __name__ == "__main__":
    stats, results = benchmark()
    dest = Path("reports")
    dest.mkdir(exist_ok=True)
    (dest / "metrics.json").write_bytes(canonical(stats) + b"\n")
    (dest / "findings.sarif").write_bytes(canonical(results) + b"\n")
    print(json.dumps(stats, indent=2))
    if stats["mismatches"] or stats["cases"] != 20:
        raise SystemExit(1)
