import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.auth import ROLES, Denied, Intent, Ledger
from app.client import grant, submit
from app.server import create
from engine.model import digest, public, sign
from scripts.evaluate import sample


@pytest.fixture
def service(tmp_path):
    b, t = sample()
    keys = {actor: Ed25519PrivateKey.generate() for actor in ROLES}
    now = [1000]
    store = Ledger(
        tmp_path / "state.db", {a: public(k) for a, k in keys.items()}, t.plan, lambda: now[0]
    )
    with TestClient(create(store, t)) as c:
        yield c, store, keys, b.model_dump(), now


def send(c, token, action="metrics", body=None):
    return c.post(
        "/" + action,
        headers={"Authorization": "Bearer " + token},
        json={} if body is None else body,
    )


def test_lifecycle(service):
    c, s, k, b, now = service
    assert c.get("/healthz").json()["ready"]
    for _ in range(2):
        assert submit(c, "reviewer", k["reviewer"], s.plan, "review", b)["accepted"]
    b["receipts"].pop()
    assert not submit(c, "reviewer", k["reviewer"], s.plan, "review", b)["accepted"]
    metrics = submit(c, "reader", k["reader"], s.plan, "metrics", {})
    assert metrics["reviews"] == 2 and metrics["held"] == 1
    audit = submit(c, "reader", k["reader"], s.plan, "audit", {})
    assert {"accepted", "held"} <= {r["status"] for r in audit}
    assert all(set(x) == {"seq", "at", "actor", "action", "status", "reference"} for x in audit)


def test_single_use_concurrent(service):
    c, s, k, b, now = service
    request = Intent(action="metrics", actor="reader", payload=digest({}))
    proof = sign(s.challenge(request), k["reader"])

    def exchange(_):
        try:
            return s.exchange(proof)
        except Denied:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        wins = [g for g in pool.map(exchange, range(8)) if g]
        assert len(wins) == 1

        def read(_):
            try:
                return s.listing(wins[0].token, "metrics")
            except Denied:
                return None

        assert sum(bool(v) for v in pool.map(read, range(8))) == 1


@pytest.mark.parametrize("delta,passes", [(29, True), (30, False), (31, False)])
def test_proof_expiry(service, delta, passes):
    c, s, k, b, now = service
    challenge = s.challenge(Intent(actor="reader", action="metrics", payload=digest({})))
    now[0] += delta
    proof = sign(challenge, k["reader"])
    assert (c.post("/exchange", json=proof.model_dump()).status_code == 200) == passes
    assert c.post("/exchange", json=proof.model_dump()).status_code == 403


@pytest.mark.parametrize("delta,passes", [(44, True), (45, False), (46, False)])
def test_grant_expiry(service, delta, passes):
    c, s, k, b, now = service
    g = grant(c, "reader", k["reader"], s.plan, "metrics", {})
    now[0] += delta
    assert (send(c, g.token).status_code == 200) == passes
    assert send(c, g.token).status_code == 403
    assert g.token.encode() not in s.path.read_bytes()


def test_disable_is_immediate_and_durable(service):
    c, s, k, b, now = service
    g = grant(c, "reviewer", k["reviewer"], s.plan, "review", b)
    request = Intent(actor="reviewer", action="review", payload=digest(b))
    outstanding = sign(s.challenge(request), k["reviewer"])
    assert submit(c, "admin", k["admin"], s.plan, "revoke", {"actor": "reviewer"}) == {
        "disabled": "reviewer"
    }
    assert send(c, g.token, "review", b).status_code == 403
    assert c.post("/exchange", json=outstanding.model_dump()).status_code == 403
    second = Ledger(s.path, s.pins, s.plan, s.clock)
    with pytest.raises(Denied):
        second.challenge(request)
    assert submit(c, "admin", k["admin"], s.plan, "metrics", {})["disabled"] == 1


def test_scopes_and_signatures(service):
    c, s, k, b, now = service
    assert (
        c.post(
            "/challenge", json={"actor": "reader", "action": "revoke", "payload": digest({})}
        ).status_code
        == 403
    )
    g = grant(c, "reader", k["reader"], s.plan, "metrics", {})
    assert send(c, g.token, "audit").status_code == 403
    assert send(c, g.token).status_code == 403
    g = grant(c, "reviewer", k["reviewer"], s.plan, "review", b)
    b["requests"].reverse()
    assert send(c, g.token, "review", b).status_code == 403
    challenge = s.challenge(Intent(actor="reader", action="audit", payload=digest({})))
    with pytest.raises(Denied):
        s.exchange(sign(challenge, k["admin"]))
    with pytest.raises(Denied):
        s.exchange(sign(challenge, k["reader"]))


@pytest.mark.parametrize("url", ["review", "metrics", "audit", "revoke"])
def test_no_auth(service, url):
    c, s, k, b, now = service
    data = {"review": b, "revoke": {"actor": "reader"}}.get(url, {})
    assert c.post("/" + url, json=data).status_code == 403


def test_request_limits(service):
    c, *_ = service
    for raw, status in [
        (b"{", 422),
        (b'{"key":1,"key":2}', 422),
        (b" " * 262145, 413),
        (json.dumps({"marker": "hidden"}).encode(), 422),
    ]:
        r = c.post("/review", headers={"Content-Type": "application/json"}, content=raw)
        assert r.status_code == status and "hidden" not in r.text
        assert r.headers["cache-control"] == "no-store"
    assert c.post("/review", content=b"{}").status_code == 415


def test_backup_and_version_failure(service, tmp_path):
    c, s, k, b, now = service
    submit(c, "reviewer", k["reviewer"], s.plan, "review", b)
    target = tmp_path / "backup.db"
    with closing(sqlite3.connect(s.path)) as db, closing(sqlite3.connect(target)) as dest:
        db.backup(dest)
        db.execute("PRAGMA user_version=2")
    assert c.get("/healthz").status_code == 503
    assert c.post("/metrics", json={}).status_code == 503
    with pytest.raises(ValueError):
        Ledger(s.path, s.pins, s.plan)
    restored = Ledger(target, s.pins, s.plan, s.clock)
    with closing(sqlite3.connect(restored.path)) as db:
        assert db.execute("SELECT COUNT(*) FROM reviews").fetchone()[0] == 1
    with pytest.raises(ValueError):
        Ledger(target, s.pins, "a" * 64)
