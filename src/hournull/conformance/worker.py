# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run a separate writer or a read-only MCP server on the configured backend."""

import asyncio
import json
import sys
from dataclasses import asdict, replace
from datetime import datetime
from pathlib import Path

from hournull.config import load_config

from .fixture import ALL, DATASETS, generate
from .session import backend


def main() -> None:
    """Stage the test events and print the receipts, or serve the store on stdio."""
    action, source, destination = sys.argv[1:4]
    path = Path(source) if source else None
    config = load_config(path)
    if action == "stage":
        store = backend(config)
        events = generate(datetime.fromisoformat(sys.argv[4]))
        receipts = [store.stage(name, (e for d, e in events if d == name)) for name in DATASETS]
        print(json.dumps([asdict(r) for r in receipts]))
        return
    from hournull.server import open_backend
    from hournull.server.dispatch import Principal, build_server
    from hournull.server.transport import stdio

    root = Path(destination)
    settings = replace(config.server, audit_dir=root, spill_dir=root.parent / "spill")
    config = replace(config, server=settings, scopes={"reader": ALL})
    reader, caps = open_backend(config, path, "clean", None)
    who = Principal("conformance", "reader", "stdio", "127.0.0.1")
    asyncio.run(stdio(build_server(config, reader, caps, who, "clean")))


if __name__ == "__main__":
    main()
