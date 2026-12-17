"""Drive a fixed set of signed requests through a real MCP stdio session."""

import asyncio
import secrets
import subprocess  # nosec B404
import sys
import tempfile
from datetime import timedelta
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from engine.model import (
    EVENTS,
    Anchor,
    Bundle,
    Observation,
    Plan,
    Snapshot,
    Trust,
    canonical,
    digest,
    public,
    sign,
    valid,
)
from engine.policy import request_for
from engine.verify import CATALOG
from lab.observer import read_state
from lab.resource import Reply, Settings, prepare
from lab.server import catalog

ROOT = Path(__file__).resolve().parents[1]


def upstream():
    data = subprocess.run(  # nosec B603
        [sys.executable, "-I", str(ROOT / "scripts/taskbound.py")],
        capture_output=True,
        check=True,
        timeout=150,
    )
    anchor = Anchor.model_validate_json(data.stdout)
    if anchor.events != EVENTS or anchor.current_grants != 0:
        raise ValueError("upstream incomplete")
    return anchor


def configure(root: Path, anchor: Anchor):
    plan = Plan(version="br/1", run=secrets.token_hex(32), catalog=CATALOG, upstream=anchor)
    agent, resource, observer = (Ed25519PrivateKey.generate() for _ in range(3))
    trust = Trust(
        plan=digest(plan), agent=public(agent), resource=public(resource), observer=public(observer)
    )
    prepare(root / "lab.db")
    (root / "settings.json").write_bytes(canonical(Settings(plan=trust.plan, agent=trust.agent)))
    (root / "resource.key").write_bytes(resource.private_bytes_raw())
    return plan, trust, agent, observer


async def execute(session, db, plan, trust, agent, observer):
    init = await session.initialize()
    found = await session.list_tools()
    if (
        not init.capabilities.tools
        or found.nextCursor
        or catalog(found.tools) != trust_catalog(plan)
    ):
        raise ValueError("tool catalog mismatch")
    log = Bundle(plan=plan, requests=[], receipts=[], observations=[], snapshots=[])
    for i in range(24):
        req = request_for(trust.plan, i)
        q = sign(req, agent)
        before, n0 = read_state(db)
        response = await session.call_tool(
            req.tool,
            {"call": q.model_dump(mode="json")},
            read_timeout_seconds=timedelta(seconds=10),
        )
        after, n1 = read_state(db)
        if response.isError:
            raise RuntimeError(f"no valid tool response at step {i}")
        reply = Reply.model_validate(response.structuredContent)
        if not valid(reply.receipt, trust.resource):
            raise ValueError("untrusted resource")
        ref = dict(index=i, plan=trust.plan, rid=req.rid)
        obs = Observation(
            **ref,
            request=digest(q),
            response=digest(reply.receipt),
            decision=reply.receipt.body.decision,
            reason=reply.receipt.body.reason,
            output=None if reply.result is None else digest(reply.result),
        )
        snap = Snapshot(**ref, before=before, after=after, start_rows=n0, end_rows=n1)
        log.requests.append(q)
        log.receipts.append(reply.receipt)
        log.observations.append(sign(obs, agent))
        log.snapshots.append(sign(snap, observer))
    return log, trust, init.protocolVersion


def trust_catalog(plan):
    if plan.catalog != CATALOG:
        raise ValueError("unknown catalog")
    return CATALOG


async def session_run(root, config):
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "lab.server"],
        cwd=ROOT,
        env={"BR_LAB": str(root), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"},
    )
    async with (
        stdio_client(params) as streams,
        ClientSession(*streams, read_timeout_seconds=timedelta(seconds=25)) as session,
    ):
        return await execute(session, root / "lab.db", *config)


def generate(anchor: Anchor):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        return asyncio.run(session_run(root, configure(root, anchor)))
