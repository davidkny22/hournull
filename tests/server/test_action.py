# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json

from hournull.cli import main
from hournull.server import open_server
from hournull.server.tools import call_tool, list_tools


def test_action(setup):
    config, _ = setup
    config.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["*"]\n')
    source = config.with_name("requests.jsonl")
    method = "CustomVerb"
    request = {
        "timestamp": "2023-07-10T00:00:00Z",
        "event_type": "http",
        "http": {"http_method": method, "url": "/"},
    }
    alert = {
        "timestamp": request["timestamp"],
        "event_type": "alert",
        "alert": {"signature_id": 1, "signature": "Test rule", "action": "allowed"},
    }
    source.write_text(json.dumps(request) + "\n" + json.dumps(alert) + "\n")
    assert main(["ingest", "--config", str(config), "--dataset", "logs", str(source)]) == 0
    cfg, reader = open_server(config)
    scope = cfg.scopes["reader"]

    def call(tool, **args):
        return json.loads(call_tool(reader, scope, tool, args)["text"])

    schemas = {t["name"]: t["inputSchema"]["properties"] for t in list_tools(scope)}
    assert "action" not in schemas["entity_timeline"]["kind"]["enum"]
    assert call("entity_timeline", kind="action", value=method)["code"] == "error"
    for tool in ("search_events", "count_by", "top_values"):
        assert "action" in schemas[tool]["where"]["items"]["properties"]["field"]["enum"]
        if tool != "search_events":
            assert "action" in schemas[tool]["field"]["enum"]
        args = (
            {"fields": ["http_request.http_method"]}
            if tool == "search_events"
            else {"field": "action"}
        )
        condition = {"field": "action", "op": "eq", "value": method}
        reply = call(tool, where=[condition], **args)
        (row,) = reply["rows"]
        assert reply["untrusted_notice"]
        cell = (
            row["event"]["http_request"]["http_method"] if tool == "search_events" else row["value"]
        )
        assert cell["$untrusted"]["value"] == method
        condition["value"] = method.lower()
        assert call(tool, where=[condition], **args)["rows"] == []
        condition["value"] = 4624
        assert call(tool, where=[condition], **args)["code"] == "error"
    where = [{"field": "action", "op": "eq", "value": "Test rule"}]
    (row,) = call("search_events", where=where, fields=["action"])["rows"]
    assert row["event"] == {"action": "allowed"}
