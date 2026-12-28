# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import asyncio
import os
from time import monotonic

from hournull.audit import verify

from .connections import client, configure, records, run, serving


def test_registered_disconnect(setup):
    path, _ = setup
    root = path.parent
    url = configure(
        path,
        """
[auth]
mode="company"
[components.verifiers.company]
name="visitor"
[store]
backend="fixture"
[components.backends.fixture]
marker="admitted"
""",
    )
    dist = root / "fixture-1.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: fixture\nVersion: 1\n")
    (dist / "entry_points.txt").write_text(
        "[hournull.verifiers]\ncompany=fixture:Verifier\n"
        "[hournull.backends]\nfixture=fixture:Store\n"
    )
    (root / "fixture.py").write_text("""
from pathlib import Path
from time import monotonic,sleep
from mcp.server.auth.provider import AccessToken
from hournull.store.contract import QueryResult

class Verifier:
    def __init__(self,table):
        self.name=table["name"]
    async def verify_token(self,token):
        return AccessToken(token=token,client_id=self.name,scopes=["power"])

class Store:
    capabilities=frozenset()
    def __init__(self,table):
        self.marker=Path(__file__).with_name(table["marker"])
    def open_readonly(self,variant,snapshot):
        return self
    def run(self,q,scope):
        if q.tool=="search_events":
            self.marker.touch()
            deadline=monotonic()+15
            while not self.marker.with_name("release").exists():
                if monotonic()>deadline:
                    raise TimeoutError
                sleep(0.01)
        return QueryResult([],0,False,[])
""")

    async def exercise():
        async def disconnect():
            async with client(path, url, None, "example") as c:
                assert "sql" not in {t.name for t in (await c.list_tools()).tools}
                await c.call_tool("search_events", {})

        task = asyncio.create_task(disconnect())
        deadline = monotonic() + 20
        while not (root / "admitted").exists():
            if task.done():
                await task
            assert monotonic() < deadline
            await asyncio.sleep(0.02)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        async with client(path, url, None, "example") as c:
            assert not (await c.call_tool("describe_store", {})).is_error
            (root / "release").touch()
            while len(records(path)) < 2:
                assert monotonic() < deadline
                await asyncio.sleep(0.02)
            assert not (await c.call_tool("describe_store", {})).is_error

    with serving(path, url, env={**os.environ, "PYTHONPATH": str(root)}):
        run(exercise())
    assert verify(root / "hournull-audit").count == 3
    log = records(path)
    assert all(
        e["metadata"]["labels"] == ["company"]
        and e["ai_agent"]["uid"] == "visitor"
        and e["status_id"] == 1
        for e in log
    )
    assert [e["api"]["operation"] for e in log] == [
        "describe_store",
        "search_events",
        "describe_store",
    ]
