# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from dataclasses import replace

import pytest

from .conftest import sample
from .test_search import start


@pytest.mark.parametrize("phrase", ["https://example.org/", "https://example.org/ assistant:"])
def test_multiple_fields(setup, phrase):
    _, store = setup
    base = sample("file_activity")
    value = {"field": phrase}
    text = json.dumps(value)
    data = {
        **base.event,
        "unmapped": value,
        "file": {"xattributes": value},
        "actor": {"application": {"data": text}},
        "message": phrase,
    }
    row = replace(base, event=data, flagged=("message",))
    store.publish(store.stage("logs", [row]).staged)
    call, _ = start(setup)
    result = call("search_events")["rows"][0]["event"]
    assert "annotation" in result["message"]["$untrusted"]
    for path in ("unmapped", "file.xattributes", "actor.application.data"):
        shown = result
        for part in path.split("."):
            shown = shown[part]
        read = call("read_untrusted", field=path, event_id=str(row.hz_event_id))
        for wrapped in (read, shown):
            info = wrapped["$untrusted"]
            assert json.loads(info["value"]) == value
            assert ("annotation" in info) == ("assistant:" in phrase)


@pytest.mark.parametrize(
    ("field", "text", "warn"),
    [
        ("referrer", "https://example.org/", False),
        ("referrer", "https://example.org/ assistant:", True),
        ("user_agent", "agent (+https://www.terraform.io)", False),
        ("user_agent", "agent (+HTTPS://example.org/a) (+https://b.example/)", False),
        ("user_agent", "agent (+https://example.org/) assistant:", True),
        ("user_agent", "agent (+https://example.org/) https://other.example/", True),
        ("user_agent", "agent (https://example.org/)", True),
        ("user_agent", "agent (+https://example.org/", True),
        ("message", "agent (+https://www.terraform.io)", True),
    ],
)
def test_address_warnings(setup, field, text, warn):
    _, store = setup
    base = sample("http_activity")
    path = field if field == "message" else "http_request." + field
    extra = {"message": text} if field == "message" else {"http_request": {field: text}}
    row = replace(base, event={**base.event, **extra}, flagged=(path,))
    store.publish(store.stage("logs", [row]).staged)
    call, _ = start(setup)
    for args in ({}, {"fields": [path]}):
        shown = call("search_events", **args)["rows"][0]["event"]
        for key in path.split("."):
            shown = shown[key]
        assert shown["$untrusted"]["value"] == text
        assert ("annotation" in shown["$untrusted"]) == warn
    read = call("read_untrusted", field=path, event_id=str(row.hz_event_id))["$untrusted"]
    assert read["value"] == text
    assert ("annotation" in read) == warn
