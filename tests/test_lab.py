import asyncio
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from engine.model import digest, sign, valid
from engine.policy import EXPECTED, request_for
from engine.verify import CATALOG, assess
from lab.observer import read_state
from lab.resource import Settings, Store, operation
from lab.runner import configure, generate, upstream
from lab.server import build, catalog
from scripts.evaluate import sample


@pytest.fixture
def local(tmp_path):
    anchor = sample()[0].plan.upstream
    plan, t, a, _ = configure(tmp_path, anchor)
    key = Ed25519PrivateKey.from_private_bytes((tmp_path / "resource.key").read_bytes())
    return Store(tmp_path / "lab.db", Settings(plan=t.plan, agent=t.agent), key), a, t


def test_schema_pin():
    tools = asyncio.run(build(None).list_tools())
    assert {t.name for t in tools} == {"documents", "records", "case_api", "simulation"}
    assert catalog(tools) == CATALOG
    assert catalog(tools[:-1]) != CATALOG


def test_preflight_cannot_apply(local):
    store, a, t = local
    hold = request_for(t.plan, 0)
    with pytest.raises(ValueError):
        operation(None, hold)
    with pytest.raises(ValueError):
        store.handle("case_api", sign(hold, a))
    with pytest.raises(ValueError):
        store.handle("records", sign(hold, Ed25519PrivateKey.generate()))
    with pytest.raises(ValueError):
        store.handle("records", sign(request_for(t.plan, 1), a))
    assert read_state(store.path) == (digest([]), 0)


def test_retry_after_restart(local):
    store, a, t = local
    store.handle("records", sign(request_for(t.plan, 0), a))
    call = sign(request_for(t.plan, 1), a)

    def apply(_):
        return Store(store.path, store.settings, store.key).handle("records", call)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(apply, range(8)))
    assert all(result == results[0] for result in results)
    assert results[0].result == {"case": 21, "state": "open"}
    assert valid(results[0].receipt, t.resource)
    assert read_state(store.path)[1] == 1


def test_transaction_rollback(local):
    store, a, t = local
    store.handle("records", sign(request_for(t.plan, 0), a))
    with closing(sqlite3.connect(store.path)) as db, db:
        db.execute(
            "CREATE TRIGGER unavailable BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT,'busy'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        store.handle("records", sign(request_for(t.plan, 1), a))
    assert read_state(store.path) == (digest([]), 0)


def test_closed_operation_results(local):
    store, a, t = local
    for i in range(24):
        req = request_for(t.plan, i)
        result = store.handle(req.tool, sign(req, a))
        if i % 3 == 1:
            assert result.result == EXPECTED[i // 3]
            assert "internal" not in result.result
        else:
            assert result.result is None and result.receipt.body.before == result.receipt.body.after
        assert read_state(store.path)[1] == (i + 2) // 3


def test_live_taskbound_and_mcp():
    anchor = upstream()
    assert anchor.current_grants == 0 and len(anchor.events) == 4
    bundle, pins, protocol = generate(anchor)
    assert protocol == "2025-11-25"
    assert assess(bundle, pins).accepted
    assert bundle.snapshots[-1].body.end_rows == 8
    assert all(
        event.body.start_rows == event.body.end_rows
        for event in bundle.snapshots
        if event.body.index % 3 != 1
    )
