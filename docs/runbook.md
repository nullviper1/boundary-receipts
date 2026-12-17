# Operating the lab

## Bring up a review

Use a trusted, disposable Python 3.12 environment with SQLite 3.35 or newer. Keep the workspace private. The proof, expiration and scope checks rely on a trusted local clock. Finish the [setup](../README.md) before running a live collection.

For a quick deployment, run `docker compose run --rm lab` after building the image. The one-shot container starts two Taskbound processes, one stdio server and a loopback review service in sequence. A named volume holds the archived report, separate review state and local role keys. Verify recovery with `docker compose run --rm lab --restart`. No host sockets or external endpoints are required at runtime.

To export only the public report, use the following command in a directory without an existing `review.html` file.

```sh
docker compose run --rm --entrypoint python lab -c "from pathlib import Path; print(Path('/data/report/index.html').read_text(encoding='utf8'))" > review.html
```

Use UTF-8 output redirection. The public page shows synthetic request IDs. Keep the volume private. Use another Compose project name for an independent run. The lab refuses to overwrite an existing review.

## Manual API walkthrough

The example below serves one archived plan. Use a fresh directory for each new plan. Run these commands with the same Python environment used for installation.

```sh
python -m scripts.ctl init --trust examples/trust.json
```

Use PowerShell to launch the server on Windows.

```powershell
$env:BR_STATE = "private/state"
python -m uvicorn app.server:factory --factory --host 127.0.0.1 --port 8291 --no-access-log --no-proxy-headers
```

On macOS or Linux, launch it with the environment variable set inline.

```sh
BR_STATE=private/state python -m uvicorn app.server:factory --factory --host 127.0.0.1 --port 8291 --no-access-log --no-proxy-headers
```

From a second terminal in the same environment, review the sample and read the ledger. The last operation disables the synthetic reviewer in this disposable database.

```sh
python -m scripts.ctl review --trust examples/trust.json --bundle examples/evidence.json
python -m scripts.ctl metrics --trust examples/trust.json
python -m scripts.ctl audit --trust examples/trust.json
python -m scripts.ctl revoke --trust examples/trust.json --disable reviewer
```

The local CLI provisions three role keys in a private directory. For separate operators, distribute each role key independently and limit directory permissions to the owner. The service needs only `state`. Never upload the keys directory. Use the CLI on loopback only. The demo has no remote TLS, admission control or high-availability design.

| Method and path | Input | Access | Result |
| --- | --- | --- | --- |
| GET /healthz | None | Local | Readiness and version |
| POST /challenge | [Intent](../schemas/intent.json) | Local | [Challenge](../schemas/challenge.json) valid 30 s |
| POST /exchange | [Signed challenge](../schemas/proof.json) | Role key | [Grant](../schemas/grant.json) valid 45 s |
| POST /review | [Bundle](../schemas/evidence.json) | Reviewer | [Report](../schemas/report.json) |
| POST /audit | `{}` | Reader or admin | Latest 100 events, newest first |
| POST /metrics | `{}` | Reader or admin | Review count, held attempts, event count, disabled roles |
| POST /revoke | [Role](../schemas/revoke.json) | Admin | Permanently disabled role in this store |

Use application/json. The [client](../app/client.py) verifies the plan and intent before signing. Each protected call consumes one Bearer grant for the exact canonical request. A repeated review needs a fresh proof. The database retains a single report for an identical bundle digest. The audit counts every attempt that reaches an authorization transaction. Parsing failures are rejected before that transaction.

```mermaid
stateDiagram-v2
  [*] --> Pending: scope and body hash
  Pending --> Consumed: expiry or failed signature
  Pending --> Granted: verified once
  Granted --> Consumed: use or expiry
  Pending --> Disabled: admin revokes role
  Granted --> Disabled: admin revokes role
  Disabled --> [*]
  Consumed --> [*]
```

## Incident handling

- **Held report**. HTTP 200 describes an evaluated bundle. Gate on `accepted`. The verification CLI exits 1 on a held bundle. On any other nonzero exit, treat the run as unavailable. Retain the inputs, verify the plan pin, inspect the failed rule and repeat collection with a fresh run ID. Never promote a stale report.
- **Authorization**. HTTP 403 covers a refused operation. Check the actor, disabled state, local time and payload. Request a fresh challenge for a permitted retry. A committed revocation invalidates outstanding authorizations for that role. It cannot undo work committed earlier.
- **Input**. HTTP 413, 415 and 422 cover size, media type and parsing. JSON bodies are capped at 256 KiB. Each stream holds at most 48 envelopes for 24 unique positions. HTTP 429 indicates 512 pending challenges. Wait for expiry. Set rate and connection limits before connecting any external callers.
- **Storage**. HTTP 503 signals unavailable storage or incompatible live schema. Stop writes and quarantine the volume. Check free space, ownership, SQLite integrity and the pin fingerprint. An incompatible database at startup stops the process.
- **Collection**. A catalog change, resource error or missing upstream trace stops collection. Verify the asset checksum, inspect `python -m scripts.catalog` and compare the manifest to the reviewed release. Never accept a changed pin automatically.

## Storage, recovery and rollback

The collector uses a temporary directory for the three signing roles, local Taskbound keys and synthetic databases. A completed run exports public pins, a signed bundle, a report, JSON Lines, SARIF and HTML. The review service persists the report, role state and audit metadata, with hashes of outstanding capabilities. It removes expired challenge and grant rows on the next authorization transaction. No server logs store raw tokens.

Choose a retention period and storage quota before running a persistent review. The lab has no automatic audit rotation. Keep only needed evidence, use owner-only permissions and encrypt retained backups. Decommission the disposable volume and keys after export under your local retention policy.

Stop the API for a consistent checkpoint. Back up `review.db` with the SQLite backup API and retain the matching public pins, trusted plan, release hash and audit checkpoint separately. The test suite checks restore and rejects newer schema versions. Inspect restored audit data offline. Never resume issuing grants from a stale backup, which could undo revocation or restore unconsumed authorizations. Re-provision fresh keys and a fresh database after an incident. Reconcile approved roles and disable retired roles before reopening.

For a rollback, stop the runner, preserve its evidence and select the previous verified tag and associated lockfile. Build into a new environment with a new volume. Verify schema compatibility offline, run the example, then repeat cold start and restart. If no prior version exists, keep the check closed until a verified fix is available.

## Changes and provenance

The wire version is `br/1`. Reject unknown fields and versions. Change the version, tests, schema exports and evaluator together for incompatible changes. Review any schema, catalog or trust changes in the diff before adoption. Run `python -m scripts.schema` to regenerate and `python -m scripts.schema --check` to compare. SQLite schema version 1 uses `PRAGMA user_version`.

Runtime and test dependencies have separate hash locks. Source pins live in `requirements.txt` and `requirements-dev.txt`. CI pins its actions by commit and verifies the [Taskbound ZIP](https://github.com/nullviper1/taskbound/releases/tag/v1.0.0) against SHA-256 `6cb5835277c74b6aabf46876ec0fcbab776f6e35f57472c13079ee2e934ae7ad`. The [SARIF validator](../scripts/validate_sarif.py) checks a pinned OASIS schema digest before use. The Docker base follows the Python 3.12 slim tag, so keep the built image digest with deployment evidence if exact replay matters.

## Report recording

The optional recording step uses Chrome, Playwright 1.66.0, Pillow 13.0.0 and imageio-ffmpeg 0.8.2 in a separate development environment. Run `python -m scripts.record` to capture the archived run and the missing-snapshot example. It also checks keyboard activation at 375 pixels and regenerates the desktop and mobile PNGs. No browser is required to generate an offline report.
