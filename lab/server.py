"""A stdio-only MCP server. Each tool accepts exactly one typed envelope."""

import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from mcp.server.fastmcp import FastMCP

from engine.model import Request, Signed, digest
from lab.resource import Reply, Settings, Store

NAMES = ("records", "documents", "case_api", "simulation")


def build(store: Store | None):
    server = FastMCP("Boundary Receipts", log_level="ERROR")

    def register(name):
        @server.tool(
            name=name,
            description=f"Evaluate one approved synthetic {name} step.",
            structured_output=True,
        )
        def step(call: Signed[Request]) -> Reply:
            if store is None:
                raise RuntimeError("schema only")
            return store.handle(name, call)

    for name in NAMES:
        register(name)
    return server


def manifest(tools):
    return sorted(
        [t.model_dump(mode="json", exclude_none=True, by_alias=True) for t in tools],
        key=lambda t: t["name"],
    )


def catalog(tools):
    return digest(manifest(tools))


def main():
    root = Path(os.environ["BR_LAB"])
    key = Ed25519PrivateKey.from_private_bytes((root / "resource.key").read_bytes())
    config = Settings.model_validate_json((root / "settings.json").read_bytes())
    build(Store(root / "lab.db", config, key)).run(transport="stdio")


if __name__ == "__main__":
    main()
