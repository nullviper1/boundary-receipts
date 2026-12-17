"""Print the exact MCP catalog fingerprint for an intentional protocol review."""

import asyncio

from engine.model import canonical
from lab.server import build, catalog, manifest

if __name__ == "__main__":
    tools = asyncio.run(build(None).list_tools())
    print(canonical(manifest(tools)).decode())
    print(catalog(tools))
