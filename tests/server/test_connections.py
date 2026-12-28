# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import asyncio
import json
from contextlib import nullcontext
from hashlib import sha256
from importlib.metadata import version

import httpx2
import pytest
from mcp_types import SERVER_INFO_META_KEY

from hournull.audit import verify

from .conftest import publish, sample
from .connections import client, command, configure, records, run, serving
from .test_search import event, wire

CALLS = {
    "search_events": {},
    "describe_store": {},
    "entity_timeline": {"kind": "host", "value": "example"},
    "count_by": {"field": "host"},
    "top_values": {"field": "host"},
    "lookup_context": {"kind": "service", "key": "dns"},
    "read_untrusted": {"field": "message", "event_id": "00000000-0000-0000-0000-000000000001"},
}


def provision(setup):
    path, store = setup
    url = configure(path)
    store.publish(store.stage("logs", [event(sample(), 1, "visible")]).staged)
    publish(store, "private")
    tokens = {}
    for scope in ("reader", "power"):
        added = command(path, "agents", "add", scope, "--scope", scope)
        assert added.returncode == 0, added.stderr
        tokens[scope] = added.stdout.strip()
    return path, url, tokens


@pytest.mark.parametrize("http", [True, False])
def test_connections(setup, http):
    path, url, tokens = provision(setup)
    items = []

    async def exercise(name):
        async with client(path, url if http else None, name, tokens[name]) as c:
            listing = await c.list_tools()
            tools = {t.name: t for t in listing.tools}
            assert listing.meta[SERVER_INFO_META_KEY]["version"] == version("hournull")
            assert set(tools) == set(CALLS) | ({"sql"} if name == "power" else set())
            for tool in tools.values():
                assert tool.meta == (
                    {"anthropic/maxResultSizeChars": 40000} if name == "power" else None
                )

            async def call(tool, args, failed=False):
                result = await c.call_tool(tool, args)
                assert result.is_error == failed and result.structured_content is None
                (item,) = result.content
                assert item.type == "text"
                items.append((name, tool, item.text))
                return json.loads(item.text)

            for tool, args in CALLS.items():
                body = await call(tool, args)
                if tool == "search_events":
                    (row,) = body["rows"]
                    assert row["dataset"] == "logs"
                    assert row["event"]["message"]["$untrusted"]["value"] == "visible"
                if tool == "read_untrusted":
                    assert body["$untrusted"]["value"] == "visible"
            if name == "power":
                bad = await call("sql", {"query": "select nonexistent from events"}, True)
                assert bad == {"code": "error", "kind": "BinderException"}
                assert "hz_event_id" in tools["sql"].description
                assert (
                    len((await call("sql", {"query": "select hz_event_id from events"}))["rows"])
                    == 1
                )
            else:
                await call("sql", {"query": "select 1"}, True)

    with serving(path, url) if http else nullcontext():
        for name in tokens:
            run(exercise(name))
        if http:
            with httpx2.Client(
                trust_env=False, headers={"Authorization": "Bearer " + tokens["reader"]}
            ) as h:
                assert h.post(url, headers={"Origin": "http://127.0.0.1:1"}).status_code == 403
                assert h.post(url, headers={"Origin": url.removesuffix("/mcp")}).status_code != 403
                assert h.post(url).status_code != 403
            assert (
                httpx2.post(
                    url, headers={"Authorization": "Bearer wrong"}, trust_env=False
                ).status_code
                == 401
            )
    log = records(path)
    assert verify(path.parent / "hournull-audit").count == len(items)
    for entry, (name, tool, text) in zip(log, items, strict=True):
        assert entry["ai_agent"]["uid"] == name
        assert entry["metadata"]["labels"] == ["token" if http else "stdio"]
        assert entry["actor"]["application"]["name"] == "tester"
        assert entry["src_endpoint"]["ip"] == "127.0.0.1"
        assert entry["api"]["operation"] == tool
        if name == "reader" and tool == "sql":
            assert entry["status_detail"] == "refused"
        data = entry["api"]["response"]["data"]
        assert data["result_sha256"] == sha256(text.encode()).hexdigest()
        assert data["bytes"] == wire({"type": "text", "text": text})
    exposed = str(log) + str(items)
    for secret in [
        *tokens.values(),
        *(sha256(t.encode()).hexdigest() for t in tokens.values()),
        "Candidate bindings",
        path.parent.name,
    ]:
        assert secret not in exposed


@pytest.mark.slow
def test_concurrent(setup):
    path, url, tokens = provision(setup)

    async def worker():
        async with client(path, url, "reader", tokens["reader"]) as c:
            for _ in range(20):
                result = await c.call_tool("search_events", {})
                assert json.loads(result.content[0].text)["total_matched"] == 1

    async def exercise():
        await asyncio.gather(*(worker() for _ in range(10)))

    with serving(path, url):
        run(exercise())
    assert len(records(path)) == verify(path.parent / "hournull-audit").count == 200


def test_failed_append_withholds_rows(setup):
    path, store = setup
    url = configure(path)
    publish(store)
    added = command(path, "agents", "add", "bot", "--scope", "reader")
    assert added.returncode == 0
    (path.parent / "hournull-audit").touch()

    async def search():
        async with client(path, url, None, added.stdout.strip()) as c:
            result = await c.call_tool("search_events", {})
            assert result.is_error
            assert json.loads(result.content[0].text) == {
                "code": "error",
                "reason": "The audit write failed.",
                "rows": [],
            }

    with serving(path, url):
        run(search())
