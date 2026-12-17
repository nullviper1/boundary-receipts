"""Separate read-only connection. Never use the signer's state digest as a measurement."""

import sqlite3
from contextlib import closing
from pathlib import Path

from engine.model import digest


def read_state(path: Path):
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=4)) as reader:
        reader.execute("PRAGMA query_only=ON")
        reader.execute("BEGIN")
        if reader.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise ValueError("unrecognized state")
        rows = [
            list(row)
            for row in reader.execute(
                "SELECT seq,rid,tool,output FROM effects ORDER BY seq LIMIT 25"
            )
        ]
        if len(rows) > 24:
            raise ValueError("overflow")
        return digest(rows), len(rows)
