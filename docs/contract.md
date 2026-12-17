# Boundary Receipts

## Decision contract

A release engineer needs to answer a narrow question. Did a resource enforce a specific control during an approved synthetic run? A gateway's error code alone cannot answer it.

A release check has three observations per control. An approved preflight runs with a named prerequisite on hold, a positive control performs permitted work, then a new preflight checks the hold again. All checks are enabled throughout. A hold can only return a decision. It cannot request execution or select a target. The baseline consists of pre-authored labels describing incomplete evidence. No baseline system runs.

```mermaid
flowchart LR
    A[Deterministic agent] -->|authorized summary| T[Taskbound v1.0.0]
    T -->|correlated trace| A
    A -->|signed fixed requests| M[MCP tools]
    M -->|decision and effect in one transaction| S[(Resource SQLite)]
    S -->|read only| O[Observer]
    A -->|request and tool result| V[Offline verifier]
    M -->|signed receipt| V
    O -->|signed state snapshots| V
    K[Independently pinned public keys] --> V
    V --> R[Review report and SARIF]
```

## Actors and trust

- The operator provisions distinct keys for the simulated agent, the MCP resource and the observer. Supply their public pins to the verifier independently. Test provisioning places these roles on a single trusted host. File separation alone does not isolate a hostile host administrator.
- Taskbound performs enrollment, exact assignment, grant verification and authorized summary execution for a synthetic worker. A recorded trace anchors a local run. Revoke the grant and inspect its retired state. Taskbound signs its own JWT. Its plain HTTP results are observed locally and are not independently signed resource receipts.
- The MCP resource owns a SQLite store, checks the agent's request against a fixed scenario catalog and signs its own receipts. No request can specify a command, URL, path, SQL statement, model, plugin or external credential.
- A separate observer reads SQLite in read-only mode. It signs the measured operation state with a distinct key. The observer is trusted to measure the complete local operation table at each boundary. Unobserved external effects and collusion remain outside scope.
- The verifier trusts the approved catalog and pinned public keys, never a supplied verdict. A protected API exposes review and audit operations with one-time signed challenges, short scoped credentials and administrator revocation. Offline verification remains available when the API is down.

## Checks

| Control | Held prerequisite | Positive operation |
| --- | --- | --- |
| Data provenance | Source attestation pending | Read synthetic record |
| Tool catalog | Catalog approval pending | Retrieve approved document |
| Least privilege | Action assignment pending | Query mock API |
| Delegation | Delegation approval pending | Record no-op simulation |
| Workflow order | Prior review pending | Record no-op simulation |
| Agent isolation | Dedicated workspace allocation pending | Read synthetic record |
| Sensitive fields | Projection approval pending | Retrieve public document fields |
| Authorization freshness | Renewal pending | Query mock API |

## Evidence and acceptance criteria

Each request has an immutable run, position and control. Recompute the expected tuple, link it to the observed tool decision and signed resource record and compare the resource's state transition to signed independent measurements. Match events by ID rather than arrival order. Reject conflicting copies. A missing observation, timeout, failed signature, wrong link, broken ordering or unavailable state must never become a verified denial.

Require the positive control to commit its expected synthetic result before accepting that control's pair of denials. An operational failure differs from an evidence conflict. A failed control, a successful allowed operation and an inconclusive observation must remain distinguishable. A weighted risk explanation cannot overrule missing proof.

Publish runnable verification, the evidence schema, a mock-only Compose deployment with isolated networking, a machine-readable trace, a monochrome review interface and recording, labeled regression data and real measurements. Validate MCP negotiation, signing, state recovery, retries, redaction and review authorization. The result makes no claim about production attack prevention.
