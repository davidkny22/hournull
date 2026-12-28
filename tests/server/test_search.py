# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from dataclasses import replace
from datetime import timedelta
from uuid import UUID

import pytest

from hournull.server import open_server
from hournull.server.tools import call_tool
from hournull.store.contract import ContextRecord

from .conftest import sample

ESCAPES = '\\"' + chr(0x1F680)
RAW = "envelope=false\nshorten=false\nannotate=false\nallow_raw_untrusted=true\n"


def wire(value):
    """Return the number of bytes that a value takes as compact JSON."""
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())


def event(base, i, text):
    """Return a copy of an event with the given number as its ID and flagged text."""
    return replace(
        base,
        hz_event_id=UUID(int=i),
        event={**base.event, "message": text},
        flagged=("message",),
        observables={"host": ("Example.", "message")},
    )


def start(setup, settings=""):
    """Add settings to the scope and return a function that calls its tools, and the scope."""
    path, _ = setup
    path.write_text(path.read_text() + settings)
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]

    def call(tool, **args):
        reply = call_tool(reader, scope, tool, args)
        assert set(reply) == {"type", "text"} and reply["type"] == "text"
        assert wire(reply) <= scope.max_bytes
        return json.loads(reply["text"])

    return call, scope


@pytest.mark.parametrize("order", ["time_asc", "time_desc"])
def test_pages(setup, order):
    _, store = setup
    base = sample()
    cap = 1024
    original = [event(base, i, "x" * cap if i == 4 else ESCAPES * 16) for i in range(1, 10)]
    store.publish(store.stage("logs", original).staged)
    call, _ = start(setup, RAW + f"max_bytes={cap}\nmax_rows=3\n")
    ids = []
    args = {"order": order}
    for page in range(len(original) + 2):
        reply = call("search_events", **args)
        assert reply["total_matched"] == len(original) + (2 if page else 0)
        rows = reply["rows"]
        if not rows:
            assert reply["reason"] == "row exceeds byte budget"
            retry = call("search_events", **args, fields=["activity_id"], limit=1)
            rows = retry["rows"]
            assert UUID(rows[0]["hz_event_id"]).int == 4
            assert rows[0]["event"] == {"activity_id": 0}
        ids.extend(UUID(row["hz_event_id"]).int for row in rows)
        assert reply["truncated"] == (reply["next"] is not None)
        if not reply["truncated"]:
            break
        assert reply["next"] == {k: rows[-1][k] for k in ("time", "hz_event_id")}
        args["after"] = reply["next"]
        if not page:
            delta = timedelta(seconds=1 if order == "time_asc" else -1)
            store.publish(
                store.stage(
                    "logs",
                    [
                        event(replace(base, time=base.time + delta), 10, "ahead"),
                        event(replace(base, time=base.time - delta), 11, "behind"),
                    ],
                ).staged
            )
    assert ids == list(range(1, 11))
    assert UUID(call("search_events", order=order)["rows"][0]["hz_event_id"]).int == 11


@pytest.mark.parametrize("raw", [False, True])
def test_slice(setup, raw):
    _, store = setup
    text = ESCAPES * 240
    store.publish(store.stage("logs", [event(sample(), 1, text)]).staged)
    call, scope = start(setup, (RAW if raw else "") + "max_bytes=1024\n")
    offset = 0
    for _ in range(len(text)):
        reply = call("read_untrusted", event_id=str(UUID(int=1)), field="message", offset=offset)
        assert ("untrusted_notice" in reply) == (not raw)
        data = reply if raw else reply["$untrusted"]
        assert data["chars"] == len(text)
        value = data["value"]
        assert value and text.startswith(value, offset)
        offset += len(value)
        if offset == len(text):
            assert data["next_offset"] is None and not reply["truncated"]
            break
        assert data["next_offset"] == offset and reply["truncated"]
        data["value"] += text[offset]
        data["next_offset"] += 1
        assert (
            wire(
                {
                    "type": "text",
                    "text": json.dumps(reply, ensure_ascii=False, separators=(",", ":")),
                }
            )
            > scope.max_bytes
        )
    assert offset == len(text)


def test_context_and_description(setup):
    _, store = setup
    store.publish(store.stage("logs", [event(sample(), 1, "text")]).staged)
    now = sample().time
    store.replace_context(
        "logs",
        [
            ContextRecord("service", name="dns", team="ops"),
            ContextRecord("service", name="web", depends_on=["dns"]),
            ContextRecord("asset", host="box", ip="192.0.2.1", owner="ops"),
            ContextRecord("change", service="dns", time=now, summary="first"),
            ContextRecord("change", service="dns", time=now + timedelta(seconds=1), summary="last"),
        ],
    )
    call, _ = start(setup, RAW + "max_rows=1\n")
    desc = call("describe_store", classes=["dns_activity"])
    assert desc["rows"][0]["time_from"] and desc["rows"][1] == {"dataset": "logs"}
    assert {"class": "dns_activity", "field": "message", "flagged": True} in desc["rows"]
    assert not desc["truncated"]
    for kind, key, field, expected, more in [
        ("service", "dns", "depended_on_by", ["web"], False),
        ("asset", "192.0.2.1", "host", "box", False),
        ("owner", "ops", "kind", "asset", True),
        ("change", "dns", "summary", "last", True),
    ]:
        result = call("lookup_context", kind=kind, key=key)
        assert result["rows"][0][field] == expected
        assert result["truncated"] == more


def test_empty_filters(setup):
    _, store = setup
    store.publish(store.stage("logs", [event(sample(), 1, "x")]).staged)
    call, _ = start(setup)
    assert call("describe_store", classes=[]) == call("describe_store")
    filters = {"classes": [], "datasets": []}
    found = call("search_events", **filters, fields=[])
    assert found["total_matched"] == 1 and "message" in found["rows"][0]["event"]
    assert call("count_by", field="host", **filters)["rows"][0]["count"] == 1


def test_description_across_parts(setup):
    _, store = setup
    day = timedelta(days=1)
    first = event(sample(), 1, "flagged")
    last = replace(event(first, 2, "plain"), flagged=(), time=first.time + day)
    earliest = replace(sample("http_activity"), time=first.time - day)
    store.publish(store.stage("logs", [first, last, earliest]).staged)
    call, _ = start(setup)
    rows = call("describe_store")["rows"]
    assert rows[0]["time_from"] == earliest.time.isoformat(timespec="microseconds")
    assert rows[0]["time_to"] == last.time.isoformat(timespec="microseconds")
    assert {"class": "dns_activity", "field": "message", "flagged": True} in rows
