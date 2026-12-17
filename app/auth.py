"""One-use review grants. Scope includes the operation, plan and exact request digest."""

import hashlib
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Literal

from engine.model import Digest, Opaque, Signed, Wire, canonical, digest, valid

Actor = Literal["reviewer", "reader", "admin"]
Action = Literal["review", "audit", "metrics", "revoke"]
ROLES = {
    "reviewer": {"review"},
    "reader": {"audit", "metrics"},
    "admin": {"revoke", "metrics", "audit"},
}


class Intent(Wire):
    actor: Actor
    action: Action
    payload: Digest


class Challenge(Intent):
    plan: Digest
    nonce: Opaque
    expires: int


class Grant(Wire):
    token: Opaque
    expires: int


class Revoke(Wire):
    actor: Literal["reader", "reviewer"]


class Denied(Exception):
    def __init__(self, reason):
        self.reason = reason


def fingerprint(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Ledger:
    def __init__(self, path: Path, pins: dict, plan, clock=time.time):
        self.path, self.pins, self.plan, self.clock = path, dict(pins), plan, clock
        if set(pins) != set(ROLES) or len(set(pins.values())) != 3:
            raise ValueError("one unique key per role")
        if any(len(bytes.fromhex(k)) != 32 or k != bytes.fromhex(k).hex() for k in pins.values()):
            raise ValueError("invalid role key")
        with closing(sqlite3.connect(path)) as db, db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("unsupported schema")
            if version == 0:
                db.executescript("""
                    BEGIN IMMEDIATE;
                    CREATE TABLE config(id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL);
                    CREATE TABLE disabled(actor TEXT PRIMARY KEY);
                    CREATE TABLE nonces(id TEXT PRIMARY KEY,actor TEXT NOT NULL,expires INTEGER NOT NULL);
                    CREATE TABLE grants(id TEXT PRIMARY KEY,actor TEXT NOT NULL,action TEXT NOT NULL,payload TEXT NOT NULL,expires INTEGER NOT NULL);
                    CREATE TABLE audit(seq INTEGER PRIMARY KEY,at INTEGER,actor TEXT,action TEXT,status TEXT,reference TEXT);
                    CREATE TABLE reviews(id TEXT PRIMARY KEY,report BLOB NOT NULL);
                    PRAGMA user_version=1;
                """)
                db.execute("INSERT INTO config VALUES(1,?)", (digest([plan, pins]),))
            if db.execute("SELECT fingerprint FROM config WHERE id=1").fetchone() != (
                digest([plan, pins]),
            ):
                raise ValueError("key or plan mismatch")
        self.ready()

    def check_schema(self, db):
        if db.execute("PRAGMA user_version").fetchone() != (1,) or db.execute(
            "SELECT fingerprint FROM config WHERE id=1"
        ).fetchone() != (digest([self.plan, self.pins]),):
            raise sqlite3.DatabaseError("database schema or pins changed")

    def ready(self):
        with closing(sqlite3.connect(self.path)) as db:
            self.check_schema(db)
            db.execute("SELECT seq FROM audit ORDER BY seq DESC LIMIT 1").fetchone()

    @contextmanager
    def tx(self, action):
        with closing(sqlite3.connect(self.path, timeout=4)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.check_schema(db)
            now = int(self.clock())
            db.execute("DELETE FROM nonces WHERE expires<=?", (now,))
            db.execute("DELETE FROM grants WHERE expires<=?", (now,))
            log = {"actor": "unknown", "status": "ok", "ref": None}
            try:
                yield db, now, log
            except Denied as e:
                log["status"] = e.reason
                self.log(db, now, action, log)
                db.commit()
                raise
            self.log(db, now, action, log)
            db.commit()

    @staticmethod
    def log(db, now, action, log):
        db.execute(
            "INSERT INTO audit(at,actor,action,status,reference) VALUES(?,?,?,?,?)",
            (now, log["actor"], action, log["status"], log["ref"]),
        )

    @staticmethod
    def require(db, actor, action):
        if (
            action not in ROLES[actor]
            or db.execute("SELECT 1 FROM disabled WHERE actor=?", (actor,)).fetchone()
        ):
            raise Denied("unavailable")

    def challenge(self, intent: Intent):
        with self.tx("challenge") as (db, now, log):
            log["actor"] = intent.actor
            self.require(db, intent.actor, intent.action)
            if db.execute("SELECT count(*) FROM nonces").fetchone()[0] >= 512:
                raise Denied("capacity")
            challenge = Challenge(
                **intent.model_dump(),
                plan=self.plan,
                nonce=secrets.token_urlsafe(32),
                expires=now + 30,
            )
            db.execute(
                "INSERT INTO nonces VALUES(?,?,?)",
                (digest(challenge), intent.actor, challenge.expires),
            )
            return challenge

    def exchange(self, proof: Signed[Challenge]):
        c = proof.body
        with self.tx("exchange") as (db, now, log):
            log["actor"] = c.actor
            fresh = db.execute("DELETE FROM nonces WHERE id=?", (digest(c),)).rowcount
            if (
                not fresh
                or c.plan != self.plan
                or c.expires <= now
                or not valid(proof, self.pins[c.actor])
            ):
                raise Denied("proof")
            self.require(db, c.actor, c.action)
            grant = Grant(token=secrets.token_urlsafe(32), expires=now + 45)
            db.execute(
                "INSERT INTO grants VALUES(?,?,?,?,?)",
                (fingerprint(grant.token), c.actor, c.action, c.payload, grant.expires),
            )
            return grant

    @contextmanager
    def access(self, action, token, payload):
        with self.tx(action) as (db, _, log):
            row = db.execute(
                "DELETE FROM grants WHERE id=? RETURNING actor,action,payload",
                (fingerprint(token),),
            ).fetchone()
            if not row:
                raise Denied("grant")
            log["actor"] = row[0]
            self.require(db, row[0], action)
            if row[1] != action or row[2] != digest(payload):
                raise Denied("binding")
            yield db, log

    def review(self, token, bundle, assessor):
        with self.access("review", token, bundle) as (db, log):
            result = assessor(bundle)
            log.update(status="accepted" if result.accepted else "held", ref=result.bundle_hash)
            db.execute(
                "INSERT OR IGNORE INTO reviews VALUES(?,?)", (result.bundle_hash, canonical(result))
            )
            return result

    def revoke(self, token, command):
        with self.access("revoke", token, command) as (db, log):
            db.execute("INSERT OR IGNORE INTO disabled VALUES(?)", (command.actor,))
            db.execute("DELETE FROM grants WHERE actor=?", (command.actor,))
            db.execute("DELETE FROM nonces WHERE actor=?", (command.actor,))
            log["ref"] = command.actor
            return {"disabled": command.actor}

    def listing(self, token, action):
        with self.access(action, token, {}) as (db, _):
            if action == "audit":
                db.row_factory = sqlite3.Row
                return [
                    dict(row)
                    for row in db.execute("SELECT * FROM audit ORDER BY seq DESC LIMIT 100")
                ]
            return {
                table: db.execute(query).fetchone()[0]
                for table, query in {
                    "reviews": "SELECT count(*) FROM reviews",
                    "held": "SELECT count(*) FROM audit WHERE status='held'",
                    "events": "SELECT count(*) FROM audit",
                    "disabled": "SELECT count(*) FROM disabled",
                }.items()
            }
