"""Loopback acceptance test. Run again with --restart against the same state."""

import argparse
import json
import socket
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
import uvicorn
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.auth import Ledger
from app.client import submit
from app.server import create
from engine.model import Bundle, Trust
from engine.verify import assess
from scripts.ctl import provision
from scripts.demo import save


@contextmanager
def serve(state, trust):
    pins = json.loads((state / "roles.json").read_bytes())
    app = create(Ledger(state / "review.db", pins, trust.plan), trust)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            access_log=False,
            log_level="error",
            proxy_headers=False,
            timeout_graceful_shutdown=3,
        )
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen(32)
        runner = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        runner.start()
        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{sock.getsockname()[1]}", timeout=10, trust_env=False
            ) as client:
                for _ in range(100):
                    if server.started:
                        break
                    time.sleep(0.05)
                if (
                    not server.started
                    or not client.get("/healthz").raise_for_status().json()["ready"]
                ):
                    raise RuntimeError("not ready")
                yield client
        finally:
            server.should_exit = True
            runner.join(timeout=6)
            if runner.is_alive():
                raise RuntimeError("server did not stop")


def run(base, restart):
    state, keys, report = base / "state", base / "keys", base / "report"
    if restart:
        b = Bundle.model_validate_json((report / "evidence.json").read_bytes())
        t = Trust.model_validate_json((state / "trust.json").read_bytes())
        if not assess(b, t).accepted:
            raise RuntimeError("restored evidence failed")
    else:
        from lab.runner import generate, upstream

        if any(p.exists() for p in (state, keys, report)):
            raise ValueError("select a new path or use --restart")
        b, t, v = generate(upstream())
        if not save(report, b, t, v):
            raise RuntimeError("held")
        provision(state, keys, t)

    with serve(state, t) as client:

        def send(actor, action, payload):
            key = Ed25519PrivateKey.from_private_bytes((keys / (actor + ".key")).read_bytes())
            return submit(client, actor, key, t.plan, action, payload)

        if not restart:
            result = send("reviewer", "review", b.model_dump())
            if result != assess(b, t).model_dump():
                raise RuntimeError("API and offline verification differ")
            send("admin", "revoke", {"actor": "reviewer"})
        metrics = send("reader", "metrics", {})
        events = send("reader", "audit", {})
        if metrics["reviews"] != 1 or metrics["disabled"] != 1 or metrics["held"] != 0:
            raise RuntimeError("unexpected state")
        if not any(e["status"] == "accepted" for e in events) or not any(
            e["action"] == "revoke" and e["status"] == "ok" for e in events
        ):
            raise RuntimeError("missing review or revocation")
        print("Restart verified" if restart else "Live review verified", metrics)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--root", type=Path, default=Path("/data"))
    cli.add_argument("--restart", action="store_true")
    a = cli.parse_args()
    run(a.root, a.restart)
