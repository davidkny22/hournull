# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from threading import Event

from hournull.server import open_server
from hournull.server.tools import call_tool

from .conftest import sample
from .test_search import ESCAPES, event, wire


def test_wrap_before_cut(setup):
    config, store = setup
    config.write_text(config.read_text() + "max_bytes=1024\n")
    base = sample()
    store.publish(store.stage("logs", [event(base, i, ESCAPES * 12) for i in range(1, 6)]).staged)
    cfg, reader = open_server(config)
    scope = cfg.scopes["reader"]

    response = call_tool(reader, scope, "search_events", {})
    assert wire(response) <= scope.max_bytes
    result = json.loads(response["text"])
    assert result["untrusted_notice"] and result["truncated"]
    assert result["next"]["hz_event_id"] == result["rows"][-1]["hz_event_id"]
    assert result["rows"][0]["event"]["message"]["$untrusted"]["value"] == ESCAPES * 12


def test_admission_timeout(setup, monkeypatch):
    config, _ = setup
    config.write_text(config.read_text() + "max_seconds=1\n")
    cfg, reader = open_server(config)
    scope = cfg.scopes["reader"]
    release = Event()
    finished = Event()

    def blocked(*args):
        release.wait(scope.max_seconds * 3)
        finished.set()
        raise TimeoutError

    monkeypatch.setattr(reader, "run", blocked)
    try:
        reply = call_tool(reader, scope, "search_events", {})
        assert json.loads(reply["text"]) == {"code": "error", "reason": "time budget", "rows": []}
        assert not finished.is_set()
    finally:
        release.set()
        assert finished.wait(scope.max_seconds)
