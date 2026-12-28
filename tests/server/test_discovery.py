# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from dataclasses import replace

import pytest

from hournull.server import open_server
from hournull.server.tools import call_tool
from hournull.store.contract import StoreSchema

from .conftest import sample
from .test_search import RAW, start, wire


@pytest.mark.parametrize("tool", ["search_events", "read_untrusted"])
def test_index_path(setup, tool):
    _, store = setup
    base = sample()
    address = "192.0.2.1"
    row = replace(
        base,
        event={**base.event, "src_endpoint": {"ip": address}},
        observables={"src_ip": (address, "src_endpoint.ip")},
        flagged=("src_endpoint.ip",),
    )
    other = sample("network_activity")
    other = replace(other, event={**other.event, "url": {"hostname": "example.org"}})
    store.publish(store.stage("logs", [row, other]).staged)
    call, _ = start(setup, RAW)
    search = tool == "search_events"

    def request(path):
        return call(
            tool,
            **(
                {"fields": [path], "classes": ["dns_activity"]}
                if search
                else {"field": path, "event_id": str(row.hz_event_id)}
            ),
        )

    reason = request("src_ip").get("reason", "")
    assert "src_endpoint.ip" in reason
    result = request("src_endpoint.ip")
    if search:
        assert result["rows"][0]["event"]["src_endpoint"]["ip"] == address
        assert request("url.hostname")["rows"][0]["event"] == {}
        assert request("url")["rows"][0]["event"] == {}
        assert "url.hostname" not in request("domain")["reason"]
        assert "url.hostname" in call(tool, fields=["domain"])["reason"]
        assert request("class_uid")["rows"][0]["event"]["class_uid"] == base.event["class_uid"]
    else:
        assert result["value"] == address
        reason = request("domain")["reason"]
        assert "url.hostname" in reason and "flagged" in reason


@pytest.mark.parametrize("key", ["classes", "datasets"])
@pytest.mark.parametrize("large", [False, True])
def test_visible_names(setup, monkeypatch, key, large):
    path, _ = setup
    path.write_text(path.read_text() + "max_bytes=1024\n")
    cfg, reader = open_server(path)
    names = ("web_logs", "dns_activity")
    if large:
        names += tuple(f"other_name_{i}" for i in range(80))
    schema = StoreSchema((), (), {}, None, None)
    monkeypatch.setattr(reader, "schema", lambda _: replace(schema, **{key: names}))
    reply = call_tool(reader, cfg.scopes["reader"], "search_events", {key: ["dns_activty"]})
    assert wire(reply) <= cfg.scopes["reader"].max_bytes
    reason = json.loads(reply["text"])["reason"]
    assert key in reason and "dns_activity" in reason
    if large:
        assert "describe_store" in reason and not all(name in reason for name in names)
    else:
        assert all(name in reason for name in names)
