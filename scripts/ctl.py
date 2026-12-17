"""Provision a loopback review server or sign an operation with a local role key."""

import argparse
import json
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.auth import ROLES, Ledger
from app.client import submit
from engine.model import Trust, canonical, decode, public


def provision(state, keys, trust):
    if state.exists() or keys.exists():
        raise ValueError("use new private paths")
    state.mkdir(mode=0o700, parents=True)
    keys.mkdir(mode=0o700, parents=True)
    pins = {}
    for actor in ROLES:
        key = Ed25519PrivateKey.generate()
        with (keys / (actor + ".key")).open("xb") as f:
            f.write(key.private_bytes_raw())
        pins[actor] = public(key)
    (state / "trust.json").write_bytes(canonical(trust))
    (state / "roles.json").write_bytes(canonical(pins))
    Ledger(state / "review.db", pins, trust.plan)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=["init", "review", "revoke", "metrics", "audit"])
    p.add_argument("--trust", type=Path, required=True)
    p.add_argument("--state", default=Path("private/state"), type=Path)
    p.add_argument("--keys", default=Path("private/keys"), type=Path)
    p.add_argument("--bundle", type=Path)
    p.add_argument("--disable", choices=["reviewer", "reader"])
    a = p.parse_args()
    trust = Trust.model_validate(decode(a.trust.read_bytes()))
    if a.action == "init":
        provision(a.state, a.keys, trust)
        return
    if a.action == "review" and not a.bundle or a.action == "revoke" and not a.disable:
        p.error("review needs --bundle and revoke needs --disable")
    actor = {"review": "reviewer", "revoke": "admin"}.get(a.action, "reader")
    body = {}
    if a.action == "review":
        with a.bundle.open("rb") as f:
            body = decode(f.read(262145))
    elif a.action == "revoke":
        body = {"actor": a.disable}
    key = Ed25519PrivateKey.from_private_bytes((a.keys / (actor + ".key")).read_bytes())
    with httpx.Client(base_url="http://127.0.0.1:8291", trust_env=False, timeout=10) as client:
        result = submit(client, actor, key, trust.plan, a.action, body)
        print(json.dumps(result, indent=2))
        if a.action == "review" and not result["accepted"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
