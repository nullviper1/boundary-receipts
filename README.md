# Boundary Receipts

A tool says it denied a request. What changed in the database?

## A missing receipt

Removing one signed receipt leaves a gap. The verifier holds the review because it cannot establish what happened.

```text
accepted with full evidence True
accepted without receipt False inconclusive
```

<details>
<summary>Reproduce this example</summary>

Run from the repository root with the development dependencies installed. This example uses synthetic data.

```bash
python - <<'PY'
from scripts.evaluate import sample, variant, assess
bundle, trust = sample()
print('accepted with full evidence', assess(bundle, trust).accepted)
review = assess(*variant(bundle, trust, 'drop_receipt', 0))
print('accepted without receipt', review.accepted, review.checks[0].outcome)
PY
```

</details>

Boundary Receipts checks that answer in a small, reproducible MCP lab. A resource signs its decision. A second reader measures the operation table before and after the call. The release check also requires a permitted task to succeed, so a broken tool can't earn a pass by refusing everything.

[23-second demo](https://github.com/nullviper1/boundary-receipts/releases/download/v1.0.0/boundary-receipts.mp4) · [Evidence](examples/evidence.json) · [When a record goes missing](docs/hold.png) · [Runbook](docs/runbook.md)

![Black and white report showing sixteen verified preflight denials, eight successful tasks and no gaps](docs/review.png)

## Try it with an archived run

Use a fresh Python 3.12 virtual environment. Run from the repository root.

```sh
python -m pip install --require-hashes -r requirements-dev.lock
python -m scripts.demo --bundle examples/evidence.json --trust examples/trust.json --out reports/review
```

Open `reports/review/index.html`. Expand **Field projection** to see the three request IDs. The first and last decisions leave the operation table unchanged. The middle task commits the digest of one public field. Check the same IDs in [the event log](examples/events.jsonl).

The bundled public keys make the example reproducible. For a real review, the release operator must supply a trusted copy of the pins and plan digest independently. Someone who controls both inputs can replace the whole story.

## Run it from scratch

Download [Taskbound v1.0.0](https://github.com/nullviper1/taskbound/releases/tag/v1.0.0) with GitHub CLI. The bridge verifies the archive digest before loading any code. Network access is only needed during setup.

```sh
gh release download v1.0.0 -R nullviper1/taskbound -p taskbound-v1.0.0.zip --dir .vendor
python -m scripts.demo --out reports/live
python -m scripts.smoke --root reports/service
python -m scripts.smoke --root reports/service --restart
```

The smoke run starts loopback services, reviews a fresh run, disables the reviewer and checks the audit trail. The restart reopens the state and verifies the saved outcome. Use a fresh path for another run.

For an isolated Docker deployment, fetch the same archive, then run the following commands. The lab has no external network, published ports or host mounts. It uses a named volume for recovery.

```sh
docker compose build
docker compose run --rm lab
docker compose run --rm lab --restart
```

## What goes into a pass

```mermaid
flowchart LR
  T[Taskbound issuer and resource] -->|authorized summary trace| A[Agent]
  A -->|stdio| M[MCP server]
  M -->|atomic effect and receipt| D[(SQLite)]
  D -->|read only| O[Observer]
  A -->|requests and observations| V[Verifier]
  M -->|signed receipts| V
  O -->|signed snapshots| V
  K[Operator pins] --> V
  V --> R[HTML / JSON / SARIF]
  V --> F[FastAPI review]
  F --> L[(Review ledger)]
```

Each control has two **decision-only preflights** with a prerequisite pending, separated by an authorized synthetic operation. Only the middle step can execute. A fresh run negotiates [MCP over stdio](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), pins four [tool definitions](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) and makes 24 calls. The verifier joins four signed streams, derives the expected state at each step and compares it to the read-only measurements.

The baseline in the chart contains eight [illustrative incomplete records](fixtures/baseline.json). The observed column counts complete control groups. This is a check of evidence quality in a synthetic workload. No attacks run, and the chart measures no attack prevention rate.

| Rule | Required evidence | Risk points if missing or wrong |
| --- | --- | ---: |
| R1 | Approved plan, Taskbound anchor and signed request | 20 |
| R2 | Agent observation linked to the exact response | 15 |
| R3 | Resource signature, decision, reason and transition | 25 |
| R4 | Read-only state digests and row counts | 25 |
| R5 | Same-control positive operation succeeded | 15 |

Risk is the sum of failed checks per step, from 0 to 100. Each check is mandatory. Missing evidence yields `inconclusive`, a reported tool failure yields `operational_error`, contradictory proof yields `conflict` and an absent positive control can downgrade either denial to `control_failed`. All four outcomes hold the release. A failed collection exits without a pass.

## Measurements

Windows x64, CPython 3.12.16. [Twenty labeled cases](fixtures/benchmark_data.json) cover shuffled arrivals, repeated receipts, data loss, a lagging observer, errors and incompatible keys. A positive classification means **hold the release**.

```json
{"cases":20,"f1":1.0,"fn":0,"fp":0,"mismatches":[],"p50_ms":22.422,"p95_ms":37.757,"passes":5,"precision":1.0,"recall":1.0,"tn":6,"tp":14}
```

[Classification results](examples/metrics.json) count each label once. The timer covers 100 verifier calls across five passes and excludes fixture generation and parsing. The small, authored corpus tests regressions. It does not estimate field accuracy.

The separate [concurrency run](examples/scale.json) parses and verifies the same 49,433-byte bundle 100 times per group. Throughput includes pool startup. Per-job latency excludes queue time. The figures omit collection, HTTP and disk I/O.

| Workers | Bundles/s | p50 ms | p95 ms | p99 ms |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 45.10 | 22.694 | 26.172 | 30.375 |
| 4 | 83.32 | 47.561 | 53.539 | 57.492 |
| 8 | 73.98 | 107.245 | 126.976 | 132.474 |

```sh
python -m pytest -q
python scripts/evaluate.py
python -m scripts.scale
python -m scripts.schema --check
ruff check .
ruff format --check .
bandit -q -r app engine lab scripts
```

## Threat model

| Failure | Safeguard | Residual risk |
| --- | --- | --- |
| Tool returns a generic error | Require the signed reason, unchanged state and a positive operation | Collection failures still need diagnosis |
| Partial or conflicting export | Pin the run, signatures, expected order and state transitions | A trusted reader can miss unmeasured effects |
| Stale approval or repeated review request | Bind one-use proofs and grants to the actor, plan, operation and payload | Requires a trusted clock and host |
| Unexpected tool definitions | Hash the entire discovered catalog before calling it | Reviewing a new catalog remains an operator decision |
| Replaced evidence and keys | Provision trust outside the bundle | The demo provisions all roles on one host |
| External disclosure | Closed operations, synthetic inputs, no remote model or writable host bind | Treat the persistent lab volume as private |

## Scope

Taskbound enrolls a worker, verifies possession, authorizes one case summary, checks the grant downstream and retires it. A trace ties that upstream check to the run. The four lab tools enforce their own signed plan. Taskbound's token does not authorize those calls.

This release targets a release engineer validating a fixed workload on a trusted machine. The reader measures one operation table at discrete boundaries. Transient changes between snapshots, other stores, host compromise and colluding signers are outside the evidence model.

Read the [design contract](docs/contract.md), [control matrix and case study](docs/controls.md), [API and recovery guide](docs/runbook.md) and [source notices](NOTICE.md). The [mobile report](docs/mobile.png) uses native keyboard-accessible disclosure controls.

[MIT](LICENSE)
