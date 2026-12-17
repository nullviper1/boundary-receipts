"""Run the lab or verify a saved bundle against separately provisioned trust."""

import argparse
import json
from pathlib import Path

from engine.model import Bundle, Trust, canonical, decode
from engine.report import html
from engine.verify import assess, sarif


def save(out, bundle, trust, protocol):
    report = assess(bundle, trust)
    out.mkdir(parents=True, exist_ok=False)
    for name, obj in [
        ("report.json", report),
        ("evidence.json", bundle),
        ("trust.json", trust),
        ("review.sarif", sarif([report])),
    ]:
        (out / name).write_bytes(canonical(obj) + b"\n")
    (out / "events.jsonl").write_bytes(
        b"".join(
            canonical({"run": report.run, "check": x.model_dump()}) + b"\n" for x in report.checks
        )
    )
    (out / "index.html").write_text(html(report), encoding="utf8", newline="\n")
    print(
        json.dumps(
            {
                "protocol": protocol,
                "bundle": report.bundle_hash,
                "accepted": report.accepted,
                "counts": report.counts,
            }
        )
    )
    return report.accepted


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--bundle", type=Path)
    p.add_argument("--trust", type=Path)
    args = p.parse_args()
    if args.out.exists() or bool(args.bundle) != bool(args.trust):
        p.error("use a fresh output directory and supply both verification inputs or neither")
    if args.bundle:
        with args.bundle.open("rb") as b, args.trust.open("rb") as t:
            bundle = Bundle.model_validate(decode(b.read(262145)))
            trust = Trust.model_validate(decode(t.read(262145)))
        protocol = "offline"
    else:
        from lab.runner import generate, upstream

        bundle, trust, protocol = generate(upstream())
    if not save(args.out, bundle, trust, protocol):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
