# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep result preparation within one call's budget."""

import asyncio
import json
from time import perf_counter

from hournull.server import budget, open_server, results
from hournull.server.tools import call_tool
from hournull.store.reader import call_deadline

from .conftest import sample
from .connections import client, command, configure, run, serving
from .test_search import event


def test_deadline_before_each_cell(setup, monkeypatch):
    config, _ = setup
    cfg, reader = open_server(config)
    visited = []
    original = results.sql_cell

    def cell(value, scope):
        visited.append(value)
        answer = original(value, scope)
        deadline = call_deadline.get()
        monkeypatch.setattr(budget, "monotonic", lambda: deadline)
        return answer

    monkeypatch.setattr(results, "sql_cell", cell)
    result = call_tool(
        reader,
        cfg.scopes["reader"],
        "sql",
        {"query": "SELECT 1 AS a, 2 AS b"},
        capabilities=frozenset({"sql"}),
    )
    assert json.loads(result["text"]) == {"code": "error", "reason": "time budget", "rows": []}
    assert visited == [1]


def test_large_result_does_not_stall_another_agent(setup):
    path, store = setup
    url = configure(path)
    path.write_text(
        path.read_text().replace(
            "[scopes.power]", '[scopes.power]\nmax_memory="512MB"\nmax_seconds=1'
        )
    )
    # The aggregate holds 200 * 200 * 20 copies of a 60-character value.
    store.publish(
        store.stage("logs", [event(sample(), i, "ab cd " * 10) for i in range(200)]).staged
    )
    tokens = {}
    for name in ("power", "reader"):
        added = command(path, "agents", "add", name, "--scope", name)
        assert added.returncode == 0
        tokens[name] = added.stdout.strip()

    async def exercise():
        async with (
            client(path, url, None, tokens["power"]) as big,
            client(path, url, None, tokens["reader"]) as small,
        ):

            async def probe():
                start = perf_counter()
                result = await small.call_tool("count_by", {"field": "class_uid"})
                assert json.loads(result.content[0].text)["rows"][0]["count"] == 200
                return perf_counter() - start

            usual = max([await probe() for _ in range(3)])
            query = (
                "SELECT string_agg(a.event->>'$.message', '') AS value "
                "FROM events a, events b, (SELECT hz_event_id FROM events LIMIT 20) c"
            )
            pending = asyncio.create_task(big.call_tool("sql", {"query": query}))
            waits = []
            overlapping = []
            while not pending.done():
                waits.append(await probe())
                overlapping.append(not pending.done())
            result = json.loads((await pending).content[0].text)
            if "code" in result:
                assert result == {"code": "error", "reason": "time budget", "rows": []}
            else:
                assert result["rows"][0]["value"]["$untrusted"]["chars"] == 200 * 200 * 20 * 60
            after = await probe()
            print(
                f"Usual call {usual:.6f}s, slowest probe {max(waits):.6f}s, next call {after:.6f}s."
            )
            assert any(overlapping)

    with serving(path, url):
        run(exercise())


def test_large_text_does_not_enter_address_parser(setup, monkeypatch):
    import ipaddress

    from hournull.server.sql_cells import sql_cell
    from hournull.store import sql_cells

    longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
    original = ipaddress.ip_address

    def bounded(value):
        assert len(value) <= len(longest)
        return original(value)

    monkeypatch.setattr(ipaddress, "ip_address", bounded)
    monkeypatch.setattr(sql_cells, "ip_address", bounded)
    cfg, reader = open_server(setup[0])
    scope = cfg.scopes["reader"]
    text = "x" * 500_001
    reply = call_tool(
        reader,
        scope,
        "sql",
        {"query": "SELECT '" + text + "' AS value"},
        capabilities=frozenset({"sql"}),
    )
    data = json.loads(reply["text"])["rows"][0]["value"]["$untrusted"]
    assert data["chars"] == len(text) and data["value"] == text[: scope.shorten_chars]
    assert sql_cell(longest, scope) == longest


def test_expiry_during_fields(setup, monkeypatch):
    from hournull.server import tools

    path, store = setup
    row = sample()
    row.event["unmapped"] = {"a": "text", "b": "more"}
    store.publish(store.stage("logs", [row]).staged)
    cfg, reader = open_server(path)
    visited = []
    parent = tools.parent

    def inspect(path):
        visited.append(path)
        monkeypatch.setattr(budget, "monotonic", call_deadline.get)
        return parent(path)

    monkeypatch.setattr(tools, "parent", inspect)
    result = call_tool(
        reader, cfg.scopes["reader"], "search_events", {"fields": ["unmapped.a", "unmapped.b"]}
    )
    assert visited == ["unmapped.a"]
    assert json.loads(result["text"]) == {"code": "error", "reason": "time budget", "rows": []}


def test_expiry_during_sql(setup, monkeypatch):
    from hournull.server import sql_checker

    cfg, reader = open_server(setup[0])
    visited = []
    check = sql_checker._check

    def inspect(node, names):
        if node.key == "literal":
            visited.append(node.this)
            monkeypatch.setattr(budget, "monotonic", call_deadline.get)
        return check(node, names)

    monkeypatch.setattr(sql_checker, "_check", inspect)
    result = call_tool(
        reader,
        cfg.scopes["reader"],
        "sql",
        {"query": "SELECT ((1)), (2)"},
        capabilities=frozenset({"sql"}),
    )
    assert visited == ["1"]
    assert json.loads(result["text"]) == {"code": "error", "reason": "time budget", "rows": []}
