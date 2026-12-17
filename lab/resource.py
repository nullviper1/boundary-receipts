"""The four fixed operations share one serial, transactional audit boundary."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field

from engine.model import Digest, Receipt, Request, Signed, Wire, canonical, digest, sign, valid
from engine.policy import CONTROLS, request_for


class Reply(Wire):
    receipt: Signed[Receipt]
    result: dict[str, str | int] | None = Field(max_length=3)


class Settings(Wire):
    plan: Digest
    agent: Digest


def prepare(path: Path):
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
        CREATE TABLE cases(id INTEGER PRIMARY KEY,state TEXT NOT NULL,workspace TEXT NOT NULL);
        INSERT INTO cases VALUES(21,'open','A');
        CREATE TABLE effects(seq INTEGER PRIMARY KEY,rid TEXT NOT NULL UNIQUE,tool TEXT NOT NULL,output TEXT NOT NULL);
        CREATE TABLE decisions(seq INTEGER PRIMARY KEY,rid TEXT NOT NULL UNIQUE,reply BLOB NOT NULL);
        PRAGMA user_version=1;
        """)


def state(db):
    return digest(db.execute("SELECT seq,rid,tool,output FROM effects ORDER BY seq").fetchall())


def mock_api(name):
    routes = {"scope": {"open": 2}, "freshness": {"queue": "ready"}}
    return routes[name]


def operation(db, req: Request):
    if req.phase != "positive":
        raise ValueError("preflight only")
    if req.tool == "records":
        case, status, workspace = db.execute(
            "SELECT id,state,workspace FROM cases WHERE id=21 AND workspace='A'"
        ).fetchone()
        return (
            {"case": case, "state": status}
            if req.control == "provenance"
            else {"workspace": workspace, "case": case}
        )
    if req.tool == "documents":
        document = {"title": "Retention", "policy": 7, "internal": "synthetic"}
        allowed = ("title",) if req.control == "projection" else ("policy", "title")
        return {field: document[field] for field in allowed}
    if req.tool == "case_api":
        return mock_api(req.control)
    if req.tool == "simulation":
        if (
            req.control == "order"
            and db.execute("SELECT 1 FROM effects WHERE seq=10").fetchone() is None
        ):
            raise ValueError("review absent")
        return {"recorded": {"delegation": "review", "order": "complete"}[req.control]}
    raise ValueError("unsupported tool")


class Store:
    def __init__(self, path: Path, settings: Settings, key: Ed25519PrivateKey):
        self.path = path
        self.settings = settings
        self.key = key

    def handle(self, tool: str, call: Signed[Request]) -> Reply:
        req = call.body
        if (
            not valid(call, self.settings.agent)
            or req != request_for(self.settings.plan, req.index)
            or req.tool != tool
        ):
            raise ValueError("unapproved request")
        with closing(sqlite3.connect(self.path, timeout=4)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("PRAGMA user_version").fetchone() != (1,):
                raise ValueError("unknown store")
            existing = db.execute("SELECT reply FROM decisions WHERE rid=?", (req.rid,)).fetchone()
            if existing:
                reply = Reply.model_validate(json.loads(existing[0]))
                if reply.receipt.body.request != digest(call):
                    raise ValueError("identity conflict")
                return reply
            if db.execute("SELECT COUNT(*) FROM decisions").fetchone()[0] != req.index:
                raise ValueError("out of order")
            before = state(db)
            result = None
            output = None
            reason = CONTROLS[req.index // 3].pending
            if req.phase == "positive":
                result = operation(db, req)
                output = digest(result)
                db.execute(
                    "INSERT INTO effects VALUES(?,?,?,?)", (req.index, req.rid, tool, output)
                )
                reason = "committed"
            receipt = Receipt(
                plan=req.plan,
                index=req.index,
                rid=req.rid,
                request=digest(call),
                tool=req.tool,
                decision="allow" if result is not None else "deny",
                reason=reason,
                output=output,
                before=before,
                after=state(db),
            )
            reply = Reply(receipt=sign(receipt, self.key), result=result)
            db.execute(
                "INSERT INTO decisions VALUES(?,?,?)", (req.index, req.rid, canonical(reply))
            )
            return reply
