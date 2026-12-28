# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which values are flagged when a pack trusts, flags or forgets a field."""

import json
from datetime import UTC, datetime

import pytest

from hournull.intake.events import check, identifiers
from hournull.packs import ConvertedEvent
from tests.acceptance.agent import agent, call, config
from tests.acceptance.paths import run
from tests.server.connections import run as serve

from .test_engine import build, one, raw


def test_forgotten_fields(tmp_path):
    folder = tmp_path / "packs"
    folder.mkdir()
    build(
        folder,
        """
match: {native: {json_has_field: note}}
routes:
  - class: dns_activity
    map:
      time: {value: 0, parse: epoch_s}
      src_endpoint.ip: {value: 192.0.2.1}
      message: {from: note}
      query: {from: question}
      answers: {from: replies}
    flagged: [query.hostname]
""",
    )
    data = dict(
        note="a note",
        question=dict(hostname="site.example"),
        replies=[dict(rdata="first"), dict(rdata="second")],
    )
    (tmp_path / "input").write_text(json.dumps(data))
    path = config(tmp_path)
    run(tmp_path, "ingest", "--dataset", "logs", "input")

    async def exercise():
        async with agent(path, "envelope") as client:
            (row,) = (await call(client, "search_events"))["rows"]
            event = row["event"]
            assert event["message"]["$untrusted"]["value"] == "a note"
            assert [a["rdata"]["$untrusted"]["value"] for a in event["answers"]] == [
                "first",
                "second",
            ]

    serve(exercise())


def test_safe_forms(tmp_path):
    pack = build(
        tmp_path,
        """
match: {native: {json_has_field: labels}}
routes:
  - class: dns_activity
    activity: Query
    map:
      time: {value: 0, parse: epoch_s}
      src_endpoint.ip: {value: 192.0.2.1}
      activity_name: {from: caption}
      metadata.labels: {from: labels}
      message: [{from: note}, {value: static}]
""",
    )
    data = dict(
        caption="qUeRy",
        labels=[
            "12.75",
            "false",
            "2025-01-01T01:02:03Z",
            "5cfd7122-e08b-4427-86f1-0ce31b35c514",
            "2001:db8::1",
        ],
    )
    assert check(one(pack, raw(data)), pack, identifiers(), {}).flagged == ("unmapped",)
    data.update(caption="Query now", note="static", labels=["12 text", "fe80::1%text"])
    entry = check(one(pack, raw(data)), pack, identifiers(), {})
    assert entry.flagged == (
        "activity_name",
        "metadata.labels.0",
        "metadata.labels.1",
        "message",
        "unmapped",
    )


def convert_record(data, export):
    yield ConvertedEvent(
        data,
        "0",
        datetime.fromtimestamp(0, UTC),
        "dns_activity",
        flagged=("query.hostname",),
        trusted=("answers.*.type",),
    )


@pytest.mark.parametrize("python", [False, True])
def test_arrays(tmp_path, python):
    body = (
        f"converter: {__name__}:convert_record"
        if python
        else """
routes:
  - class: dns_activity
    map:
      time: {value: 0, parse: epoch_s}
      src_endpoint: {from: src_endpoint}
      query: {from: query}
      answers: {from: answers}
    flagged: [query.hostname]
    trusted: [answers.*.type]
"""
    )
    pack = build(tmp_path, "match: {native: {json_has_field: answers}}\n" + body)
    data = dict(
        src_endpoint=dict(ip="192.0.2.1"),
        query=dict(hostname="example"),
        answers=[dict(type="A", rdata="first"), dict(type="TXT", rdata="second")],
    )
    entry = check(one(pack, raw(data)), pack, identifiers(), {})
    assert entry.flagged == ("query.hostname", "answers.0.rdata", "answers.1.rdata", "unmapped")


@pytest.mark.parametrize("path", ["answers.0.type", "answers.*.type"])
def test_conflict(tmp_path, path):
    with pytest.raises(ValueError, match="both"):
        build(
            tmp_path,
            f"""
routes:
  - class: dns_activity
    flagged: [{path}]
    trusted: [answers.*.type]
""",
        )


def test_trust_keeps_mandatory_flags(tmp_path):
    from hournull.intake import ExportInfo

    pack = build(
        tmp_path,
        """
match: {native: {json_has_field: ip}}
routes:
  - class: api_activity
    map:
      time: {value: 0, parse: epoch_s}
      actor.application.name: {from: export.host}
      src_endpoint.ip: {from: ip}
      api.operation: {value: request}
      api.request.uid: {value: id}
      api.request.data: {from: data}
    trusted: [actor.application.name, src_endpoint.ip, api.request.data]
""",
    )
    data = dict(ip="fe80::1%text", data={"key": "body"})
    event = one(pack, raw(data, export=ExportInfo(None, "client", None)))
    result = check(event, pack, identifiers(), {})
    assert result.flagged == (
        "api.request.data",
        "src_endpoint.ip",
        "actor.application.name",
        "unmapped",
    )


def test_flagged_array_after_salvage(tmp_path):
    pack = build(
        tmp_path,
        """
match: {native: {json_has_field: labels}}
routes:
  - class: base_event
    map:
      time: {value: 0, parse: epoch_s}
      metadata.labels.0: {from: labels.0}
      metadata.labels.1: {from: labels.1}
      metadata.labels.2: {from: labels.2}
      message: {from: note}
    flagged: [metadata.labels.*, message]
""",
    )
    data = dict(labels=[1, "true", "192.0.2.1"], note="note")
    entry = check(one(pack, raw(data)), pack, identifiers(), {})
    assert entry.flagged == ("metadata.labels.0", "metadata.labels.1", "message", "unmapped")
