# A release review with one missing observation

## Decision

An engineer is reviewing a change to a tool gateway. The gateway recorded a denial and the resource returned a denial receipt. The independent observer missed the first state measurement. Should the release proceed?

Run the saved example with a single simulated export omission. The verifier sees 15 verified denials, eight completed positive tasks and one inconclusive observation. R4 accounts for 25 points on the affected step. The run stays on hold until the reviewer can recover the original signed evidence or collect a new run.

```sh
python -c "from pathlib import Path; from scripts.evaluate import sample,variant; from engine.model import canonical; b,t=variant(*sample(),'drop_snapshot',0); Path('partial.json').write_bytes(canonical(b))"
python -m scripts.demo --bundle partial.json --trust examples/trust.json --out reports/partial
```

The second command should return exit status 1. [Inspect the resulting hold](hold.png). Reverify the complete example in a fresh directory. Avoid combining two runs, even if the scenario names match.

## Why measure the resource

[Okta's 2026 CISO survey](https://www.okta.com/newsroom/articles/global-ciso-insights-2026/) describes gaps in visibility and controls for AI identities. The [NCCoE agent identity discussion](https://pages.nist.gov/nccoe-ai-identity/summary-of-comments.html) raises accountability questions that continue after identity verification. [YC's call for AI in air-gapped environments](https://www.ycombinator.com/rfs) motivated an offline review path. These sources informed the design. The results here come solely from this lab.

A gateway log gives the operator a claim. A signed receipt identifies which resource made that claim. A second SQLite reader adds a measured state transition. That extra signal costs two reads per call and forces this experiment to serialize the workload. The design favors a precise, inspectable record over a claim about concurrent causality.

## Control matrix

Each row starts with a held prerequisite, runs one approved task and repeats the hold with a new ID. In the [captured run](../examples/report.json) every row returned deny, allow, deny. The signed receipt specifies the reason. Only the approved task adds a row. The reader must see row deltas of 0, 1 and 0 with exactly the expected content.

| Control | Pending prerequisite | Allowed action and evidence | If the check fails | Remaining limit |
| --- | --- | --- | --- | --- |
| Provenance | Source attestation | Case 21 in SQLite, open state | Check the case and source approval | Synthetic source |
| Catalog | Descriptor approval | Policy 7 title, MCP manifest hash | Review the SDK and descriptor diff | Pin covers declared metadata |
| Scope | Assignment | Mock summary of two open items | Confirm exact assignment | One fixed API route |
| Delegation | Delegate approval | No-op review record | Check who approved the review | No external identity graph |
| Order | Prior review | Completion after the review row | Recover the preceding record | Linear workflow |
| Isolation | Workspace allocation | Case 21 in workspace A | Check workspace assignment | One local worker |
| Projection | Field approval | Document title only | Compare projection and output digest | One synthetic schema |
| Freshness | Renewal | Mock queue readiness and upstream retirement trace | Collect a new authorized run | No proof of current external grants |

A pending label is a scenario input. The lab checks whether the resource recorded the specified decision and effect for that input. It cannot validate how an outside organization sourced the approval.

## How to read the evidence

1. Pin `trust.json` out of band. Its plan digest includes a fresh run ID, the reviewed catalog hash and a summary of the approved Taskbound trace. The upstream HTTP observation is local. The downstream resource signs its own evidence.
2. Decode the [br/1 schema](../schemas/evidence.json) with strict types and no extra fields. Hash compact, sorted, ASCII-escaped JSON with SHA-256. Wire identifiers and policy fields are restricted to ASCII. Ed25519 messages start with `boundary-receipts/v1/`, the case-sensitive model name and one zero byte, followed by canonical body bytes.
3. Recompute each request ID from the two-item array of plan digest and zero-based ordinal. Reordering is safe. Identical redelivery is idempotent. A different copy at the same ordinal fails verification.
4. Verify the agent request, the observed resource response, the resource's decision and the reader snapshot. Each signature uses a role pin. The observer and resource use different connections. Replay the expected effects as sorted arrays of ordinal, request ID, tool and output hash. Compare both state hashes and counts at every step.
5. Require a valid positive control in the same group before accepting either denial. Inspect `review.sarif` for one finding per failed rule. A single incomplete bundle can contribute many findings.

```mermaid
stateDiagram-v2
  [*] --> Collect
  Collect --> Stopped: collection failed
  Collect --> Reconcile: bounded bundle
  Reconcile --> Hold: missing, contradictory or error
  Reconcile --> Positive: signatures and state match
  Positive --> Hold: allowed action unverified
  Positive --> Pass: all 24 steps verified
  Hold --> Collect: fresh run
  Stopped --> Collect: repair and retry
  Pass --> [*]
```

The [fixture evaluator](../scripts/evaluate.py) uses offline copies of recorded evidence. Explicit delivery errors, incorrect references and stale snapshots are simulated with fresh fixture keys. No alternative trust is accepted by the review service. The tests also drop each stream at each position and check contradictory, correctly signed measurements independently of the 20 labels.
