"""Run the checksum-pinned upstream as an isolated program to avoid package collisions."""

import hashlib
import json
import sys
import tempfile
import zipfile
from pathlib import Path

SHA = "6cb5835277c74b6aabf46876ec0fcbab776f6e35f57472c13079ee2e934ae7ad"
ASSET = Path(__file__).resolve().parents[1] / ".vendor/taskbound-v1.0.0.zip"


def exercise(root):
    from agent.client import Agent, Operator, audit, auth
    from app.files import generate

    from app.server import secret
    from engine.policy import CATALOG
    from scripts.local import pair
    from scripts.provision import provision

    provision(root / "keys")
    vault = root / "keys/operator"
    generate(root / "worker.pem")
    with pair(root) as (issuer, resource):
        actor = Agent.local(issuer, resource, "observer-01", root / "worker.pem")
        operator = Operator(issuer, secret(vault, "admin"))
        reader = secret(vault, "reader")
        if actor.register().state != "pending":
            raise RuntimeError("enrollment")
        operator.approve(actor.pin(1))
        identity = actor.activate()
        operator.assign(identity, [CATALOG[1]])
        grant = actor.grant(CATALOG[1])
        result = actor.execute(grant, CATALOG[1])
        if (
            result.trace_id != grant.trace_id
            or result.result["content"][0]["text"] != "Synthetic case 21 has two open items."
        ):
            raise RuntimeError("summary mismatch")
        operator.revoke(actor.name, grant.jti)
        remaining = (
            issuer.get("/metrics", headers=auth(reader)).raise_for_status().json()["current_grants"]
        )
        logs = audit(issuer, reader, grant.trace_id) + audit(resource, reader, grant.trace_id)
        selected = ["grant.issue", "grant.status", "resource.execute", "grant.revoke"]
        good = {
            e["event"] for e in logs if e["decision"] == "allow" and e["trace_id"] == grant.trace_id
        }
        if remaining != 0 or not good.issuperset(selected):
            raise RuntimeError("missing status, execution or retirement")
        return dict(
            trace=grant.trace_id, receipt=result.receipt, events=selected, current_grants=remaining
        )


def main():
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        with ASSET.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != SHA:
                raise ValueError("unexpected Taskbound build")
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                archive.extractall(root / "src")
        sys.path.insert(0, str(root / "src"))
        print(json.dumps(exercise(root)))


if __name__ == "__main__":
    main()
