# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Record calls cancelled before a worker can start them."""

import json
import os
import subprocess
import sys
from queue import Queue
from threading import Thread
from time import monotonic, sleep

from hournull.audit import verify
from hournull.store.locks import exclusive

from .connections import records


def test_queued_calls_are_recorded(setup):
    path, _ = setup
    path.write_text(path.read_text() + '\n[[agents]]\nid="bot"\nscope="reader"\n')
    hooks = path.parent / "hooks"
    hooks.mkdir()
    (hooks / "sitecustomize.py").write_text("""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from mcp.server.lowlevel import Server

root = Path(__file__).parent
original = Server.__init__

def initialize(self, *args, **kwargs):
    handler = kwargs.get("on_call_tool")
    if handler:
        async def call(ctx, params):
            loop = asyncio.get_running_loop()
            if not (root / "admitted").exists():
                loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
            with (root / "admitted").open("a") as stream:
                stream.write("call\\n")
            try:
                return await handler(ctx, params)
            except asyncio.CancelledError:
                with (root / "cancelled").open("a") as stream:
                    stream.write("call\\n")
                raise
        kwargs["on_call_tool"] = call
    original(self, *args, **kwargs)

Server.__init__ = initialize
""")
    count = 5  # One call runs while the other four wait.
    audit = path.parent / "hournull-audit"
    lines = Queue()
    with (
        (path.parent / "stderr.txt").open("wb") as errors,
        subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-m",
                "hournull",
                "--config",
                str(path),
                "serve",
                "--stdio",
                "--agent",
                "bot",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=errors,
            env={**os.environ, "PYTHONPATH": str(hooks)},
        ) as process,
    ):

        def collect():
            for line in process.stdout:
                lines.put(json.loads(line))

        thread = Thread(target=collect, daemon=True)
        thread.start()

        def send(message):
            process.stdin.write(json.dumps(message).encode() + b"\n")
            process.stdin.flush()

        def wait_for(predicate):
            end = monotonic() + 15
            while not predicate():
                assert process.poll() is None
                assert monotonic() < end
                sleep(0.02)

        def observed(name):
            file = hooks / name
            return len(file.read_text().splitlines()) if file.exists() else 0

        try:
            send(
                {
                    "jsonrpc": "2.0",
                    "id": "init",
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "cancellation-test", "version": "1"},
                    },
                }
            )
            assert "result" in lines.get(timeout=15)
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            with exclusive(audit / "audit.lock", wait=True):
                for i in range(count):
                    send(
                        {
                            "jsonrpc": "2.0",
                            "id": i,
                            "method": "tools/call",
                            "params": {
                                "name": "unknown" if i % 2 else "search_events",
                                "arguments": {"limit": i + 1},
                            },
                        }
                    )
                wait_for(lambda: observed("admitted") == count)
                for i in range(count):
                    send(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": {"requestId": i},
                        }
                    )
                wait_for(lambda: observed("cancelled") == count)
            wait_for(lambda: len(records(path)) == count)
            assert verify(audit).count == count
            for record in records(path):
                if json.loads(record["api"]["request"]["data"])["limit"] > 1:
                    assert record["status_id"] == 2 and record["status_detail"] == "error"
                    assert record["api"]["response"]["data"]["rows"] == 0
            assert sorted(
                json.loads(e["api"]["request"]["data"])["limit"] for e in records(path)
            ) == list(range(1, count + 1))
        finally:
            process.kill()
            process.wait(timeout=10)
            thread.join(timeout=10)
