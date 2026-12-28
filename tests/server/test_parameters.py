# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from dataclasses import replace
from datetime import timedelta
from uuid import UUID

from hournull.packs.loading import COLUMNS
from hournull.server import open_server, tools
from hournull.server.tools import call_tool, list_tools
from hournull.store.compaction import maintain_partitions

from .conftest import sample
from .test_search import RAW, event, start

TEXT = {key: "192.0.2.1" if kind == "ip" else "abc" for key, kind in COLUMNS.items()}


def test_comparisons(setup):
    _, store = setup
    base = sample()
    now = base.time
    full = replace(base, observables={k: (v, "message") for k, v in TEXT.items()})
    store.publish(store.stage("logs", [full, replace(base, hz_event_id=UUID(int=2))]).staged)
    call, _ = start(setup)
    for field, value in {**TEXT, "time": now.isoformat(), **base.event}.items():
        expected = 1 if field in TEXT else 2
        if field == "time":
            lower = (now - timedelta(seconds=1)).isoformat()
            upper = (now + timedelta(seconds=1)).isoformat()
        elif field in TEXT:
            lower, upper = ("192.0.2.0", "192.0.2.2") if field.endswith("_ip") else ("a", "d")
        else:
            lower, upper = value - 1, value + 1
        for op, arg in (
            ("eq", value),
            ("ne", lower),
            ("in", [value]),
            ("contains", value[1:] if field in TEXT else "0"),
            ("prefix", value[:2] if field in TEXT else "0"),
            ("gt", lower),
            ("gte", value),
            ("lt", upper),
            ("lte", value),
            ("exists", None),
        ):
            result = call("search_events", where=[dict(field=field, op=op, value=arg)])
            if op in ("contains", "prefix") and field not in TEXT:
                assert "text field" in result["reason"]
            else:
                assert result["total_matched"] == expected, (field, op, result)
    assert call("search_events", where=[dict(field="host", op="exists")])["total_matched"] == 1
    assert (
        call(
            "search_events",
            where=[dict(field="host", op="eq", value="ABC.")],
            time_from=now.replace(tzinfo=None).isoformat(),
            time_to=now.isoformat(),
        )["total_matched"]
        == 1
    )
    assert call("entity_timeline", kind="ip", value="::ffff:192.0.2.1")["total_matched"] == 1
    assert (
        call("search_events", where=[dict(field="url", op="eq", value="' OR true --")])["rows"]
        == []
    )


def test_groups(setup):
    _, store = setup
    base = sample()
    rows = [
        replace(base, hz_event_id=UUID(int=i), observables={"user": (v, "user.name")})
        for i, v in enumerate(["c", "c", "a", "b", None])
    ]
    store.publish(store.stage("logs", rows).staged)
    call, _ = start(setup, "max_rows=2\n")
    a, b, c = ({"value": v, "count": n} for v, n in [("a", 1), ("b", 1), ("c", 2)])
    for name, params, wanted in [
        ("count_by", {}, [a, b]),
        ("top_values", {}, [c, a]),
        ("top_values", {"k": 1}, [c]),
    ]:
        result = call(name, field="user", **params)
        assert result["rows"] == wanted and result["truncated"]


def test_invalid(setup):
    _, store = setup
    store.publish(store.stage("logs", [event(sample(), 1, "secret")]).staged)
    call, scope = start(setup, RAW)
    bad = {
        "classes": ["missing"],
        "datasets": ["missing"],
        "time_from": "2020-01-01",
        "time_to": "2020-02-31T00:00:00",
        "where": [{"field": "bad", "op": "eq", "value": 1}],
        "fields": ["missing"],
        "after": {"time": "bad"},
        "order": "asc",
        "limit": False,
        "kind": "none",
        "value": 1,
        "key": [],
        "field": "missing",
        "k": 0,
        "event_id": "bad",
        "offset": -1,
    }
    good = {
        "kind": "host",
        "key": "example",
        "value": "abc",
        "field": "host",
        "event_id": str(UUID(int=1)),
    }
    schemas = list_tools(scope)
    for tool in schemas:
        name = tool["name"]
        schema = tool["inputSchema"]
        assert tool["description"] and not schema["additionalProperties"]
        assert all(v["description"] for v in schema["properties"].values())
        args = {k: good[k] for k in schema.get("required", [])}
        if name == "lookup_context":
            args["kind"] = "asset"
        if name == "read_untrusted":
            args["field"] = "message"
        for key in [*schema["properties"], "extra"]:
            reply = call(name, **{**args, key: bad.get(key, 1)})
            assert reply["code"] == "error" and key in reply["reason"], (name, key, reply)
            if key.startswith("time_"):
                assert "YYYY-MM-DD" in reply["reason"]
        for key in args:
            reply = call(name, **{k: v for k, v in args.items() if k != key})
            assert key in reply["reason"]
    for op, value, detail in [
        ("exists", False, "null"),
        ("equals", 1, "eq"),
        ("in", "bad", "list"),
        ("eq", 123, "string"),
    ]:
        assert (
            detail
            in call("search_events", where=[dict(field="host", op=op, value=value)])["reason"]
        )
    assert "tool" in call("bogus")["reason"]
    assert (
        "field" in call("read_untrusted", event_id=good["event_id"], field="activity_id")["reason"]
    )


def test_failures(setup, monkeypatch, caplog):
    cfg, reader = open_server(setup[0])
    scope = cfg.scopes["reader"]

    def call():
        return json.loads(call_tool(reader, scope, "search_events", {})["text"])

    def fail(*args):
        raise RuntimeError("private engine message")

    with monkeypatch.context() as patch:
        patch.setattr(reader, "run", fail)
        assert call() == {"code": "error", "kind": "RuntimeError"}
        assert "private engine message" in caplog.text
    original = tools.prepare
    clock = tools.monotonic()

    def late(*args):
        answer = original(*args)
        monkeypatch.setattr(tools, "monotonic", lambda: clock + scope.max_seconds)
        return answer

    monkeypatch.setattr(tools, "monotonic", lambda: clock)
    monkeypatch.setattr(tools, "prepare", late)
    assert call() == {"code": "error", "reason": "time budget", "rows": []}


def test_literal_partial_keys(setup):
    _, store = setup
    base = sample()
    values = [
        {"domain": "www.example.org", "user": "one two", "file_hash": "aabb"},
        {"domain": "www2exampleorg", "user": "onetwo", "file_hash": "ccdd"},
        {},
    ]
    store.publish(
        store.stage(
            "logs",
            [
                replace(
                    base,
                    hz_event_id=UUID(int=i),
                    observables={k: (v, "message") for k, v in row.items()},
                )
                for i, row in enumerate(values)
            ],
        ).staged
    )
    call, _ = start(setup)
    for field, op, value, count in [
        ("domain", "prefix", "WWW.", 1),
        ("domain", "contains", ".", 1),
        ("user", "contains", " ", 1),
        ("user", "prefix", "ONE ", 1),
        ("file_hash", "ne", "unknown", 2),
        ("file_hash", "eq", "unknown", 0),
        ("file_hash", "in", ["unknown", "AABB"], 1),
        ("file_hash", "prefix", "AA", 1),
    ]:
        reply = call("search_events", where=[dict(field=field, op=op, value=value)])
        assert reply["total_matched"] == count, (field, op, value, reply)


def test_index_only_projection(setup):
    _, store = setup
    base = replace(sample(), hz_event_id=UUID(int=1))
    store.publish(store.stage("logs", [base]).staged)
    call, _ = start(setup)
    for key in ("action", "time", "user", "host"):
        reply = call("search_events", fields=[key])
        assert reply["code"] == "error" and "indexed column" in reply["reason"]
    second = replace(base, hz_event_id=UUID(int=2), event={**base.event, "action": "allowed"})
    store.publish(store.stage("logs", [second]).staged)

    def check_fields():
        reply = call("search_events", fields=["action"])
        assert [r["event"] for r in reply["rows"]] == [{}, {"action": "allowed"}]
        # The fallback for stores without path metadata also recognizes host, but not time.
        for key in ("host", "time"):
            reply = call("search_events", fields=[key])
            assert reply["code"] == "error" and "indexed column" in reply["reason"]

    check_fields()
    maintain_partitions(store.root, base.time.date() + timedelta(days=1), 0, set())
    (merged,) = store.root.rglob("*.parquet")
    assert merged.name.startswith("merged-")
    check_fields()


def test_address_partial_case(setup):
    _, store = setup
    base = sample()
    store.publish(
        store.stage(
            "logs", [replace(base, observables={"src_ip": ("2001:db8::1", "message")})]
        ).staged
    )
    call, _ = start(setup)
    for value, expected in (
        ("2001:DB8::1", 1),
        ("2001:0DB8::1", 0),
        ("2001:DB8", 1),
        ("2001:db8", 1),
    ):
        result = call("search_events", where=[dict(field="src_ip", op="prefix", value=value)])
        assert result["total_matched"] == expected
    for lower, upper in (
        ("2001:db8", "2001:db9"),
        ("2001:DB8::", "2001:DB9::"),
        ("2001:DB8", "2001:DB9"),
    ):
        where = [
            dict(field="src_ip", op="gte", value=lower),
            dict(field="src_ip", op="lt", value=upper),
        ]
        assert call("search_events", where=where)["total_matched"] == 1
