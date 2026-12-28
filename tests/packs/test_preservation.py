# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check fallbacks, repaired arrays and the paths that point into them."""

import json
from datetime import UTC, datetime

import pytest

from hournull.config import ConfigError, load_config
from hournull.intake.events import check, identifiers
from hournull.intake.splunk import _time
from hournull.packs import ConvertedEvent
from hournull.packs.times import parse_time
from hournull.packs.transforms import transform

from .test_engine import build, one, raw


def test_fallback(tmp_path):
    pack = build(
        tmp_path,
        """
match: {native: {json_has_field: id}}
routes:
  - class: base_event
    map:
      time: [{from: eventtime, parse: epoch}, {from: stamp, parse: iso8601}]
      message: [{from: parts, transform: [{split: ","}, {index: 1}]}, {from: id}, {from: last}]
      end_time: [{from: end, parse: iso8601}, {from: last, parse: epoch_s}]
""",
    )
    stamp = "2024-01-01T01:02:03.123456Z"
    data = dict(id="record", stamp=stamp, parts="alone", last=2, end=stamp)
    ev = one(pack, raw(data))
    assert ev.event["message"] == "record"
    assert ev.event["unmapped"] == {
        "f1": dict(name="parts", value="alone"),
        "f2": dict(name="last", value=2),
        "f3": dict(name="end", value=stamp),
    }
    assert ev.instant == datetime.fromisoformat(stamp)
    assert one(pack, raw(dict(data, eventtime="bad"))).rejection
    bad = one(pack, raw(dict(data, end="bad")))
    assert bad.failed == {"end_time"}
    assert bad.event["end_time"] == "bad"
    first = one(pack, raw(dict(data, parts="one,two")))
    assert first.event["message"] == "two"
    assert first.event["unmapped"]["f1"] == dict(name="id", value="record")


@pytest.mark.parametrize(
    "value,us",
    [
        ("1557513467", 0),
        ("01557513467", 0),
        ("1557513467369", 369000),
        ("1557513467369913", 369913),
        ("1557513467369913239", 369913),
    ],
)
def test_epoch(value, us):
    assert parse_time(value, ("epoch", None)) == datetime(2019, 5, 10, 18, 37, 47, us, UTC)


@pytest.mark.parametrize(
    "stamp", ["2024-02-01X11:00:00Z", "2024-02-01T11:00:00+01:99", "2024-02-01 11:00:00-0060"]
)
def test_invalid_time(tmp_path, stamp):
    with pytest.raises(ValueError):
        parse_time(stamp, ("iso8601", None))
    assert _time(stamp) is None
    file = tmp_path / "settings.toml"
    file.write_text(f'[scopes.reader]\n[[agents]]\nid="a"\nscope="reader"\nexpires="{stamp}"')
    with pytest.raises(ConfigError, match="expires"):
        load_config(file)


@pytest.mark.parametrize("target", ["answers.00.rdata", "answers.rdata", "answers.01.type"])
def test_array_paths(tmp_path, target):
    with pytest.raises(ValueError, match=r"index|array"):
        build(tmp_path, f"routes:\n  - class: dns_activity\n    map:\n      {target}: {{from: x}}")


@pytest.mark.parametrize("source", ["items.01.name", "items.00"])
def test_source_index(tmp_path, source):
    with pytest.raises(ValueError, match="index"):
        build(
            tmp_path, f"routes:\n  - class: base_event\n    map:\n      message: {{from: {source}}}"
        )


@pytest.mark.parametrize(
    "header,host,port",
    [
        ("[::1]:80", "::1", 80),
        ("2001:db8::80", "2001:db8::80", None),
        ("host:443", "host", 443),
        ("evil.example:", "evil.example", None),
        ("[::1]:", "::1", None),
        ("[::1]", "::1", None),
    ],
)
def test_authority(header, host, port):
    assert transform(header, (("url_host", None),)) == host
    assert transform(header, (("url_port", None),)) == port


def test_array_salvage(tmp_path):
    pack = build(
        tmp_path,
        """
match: {native: {json_has_field: items}}
routes:
  - class: base_event
    map:
      time: {value: 0, parse: epoch_s}
      metadata.labels.0: {from: items.0}
      metadata.labels.1: {from: items.1}
      metadata.labels.2: {from: items.2}
    flagged: [metadata.labels.2]
    observables: {action: metadata.labels.2, user: metadata.labels.0}
""",
    )
    item = one(pack, raw({"items": [1, 2, "keep"]}))
    result = check(item, pack, identifiers(), {})
    assert result.event["metadata"]["labels"] == ["keep"]
    assert result.flagged == ("metadata.labels.0", "unmapped")
    assert result.observables == {"action": ("keep", "metadata.labels.0")}


def nested(raw, export):
    yield ConvertedEvent(
        {
            "actor": {"application": {"name": "client"}},
            "api": raw["api"],
            "src_endpoint": {"ip": "192.0.2.1"},
        },
        "0",
        datetime.fromtimestamp(0, UTC),
        "api_activity",
    )


@pytest.mark.parametrize("body", [{"key": "value"}, [{"a": 1}]])
@pytest.mark.parametrize("method", ["converter", "whole", "leaf"])
def test_nested_json(tmp_path, body, method):
    rule = f"converter: {__name__}:nested"
    if method != "converter":
        mapping = (
            "api: {from: api}"
            if method == "whole"
            else """api.operation: {from: api.operation}
      api.request.uid: {from: api.request.uid}
      api.request.data: {from: api.request.data}"""
        )
        rule = (
            """routes:
  - class: api_activity
    map:
      time: {value: 0, parse: epoch_s}
      actor.application.name: {value: client}
      src_endpoint.ip: {value: 192.0.2.1}
      """
            + mapping
        )
    pack = build(tmp_path, "match: {native: {json_has_field: api}}\n" + rule)
    data = dict(api=dict(operation="search", request=dict(uid="request", data=body)))
    item = one(pack, raw(data))
    entry = check(item, pack, identifiers(), {})
    assert not isinstance(entry, str), entry
    assert json.loads(entry.event["api"]["request"]["data"]) == body
    names = ("actor.application.name",) if method == "converter" else ()
    assert entry.flagged == (
        "api.request.data",
        *names,
        "api.operation",
        "api.request.uid",
        "unmapped",
    )


@pytest.mark.parametrize("flag", ["metadata.labels", "metadata.labels.2"])
def test_repaired_row(tmp_path, flag):
    import duckdb

    from tests.acceptance.paths import INGEST, run

    folder = tmp_path / "packs"
    folder.mkdir()
    (folder / "local.yaml").write_text(f"""pack: local
version: 1
ocsf_version: 1.10.0
match: {{native: {{json_has_field: items}}}}
routes:
  - class: base_event
    map:
      time: {{value: 0, parse: epoch_s}}
      metadata.labels.0: {{from: items.0}}
      metadata.labels.1: {{from: items.1}}
      metadata.labels.2: {{from: items.2}}
      actor.application: {{from: application}}
    flagged: [{flag}]
    observables: {{action: metadata.labels.2, user: metadata.labels.0}}
""")
    payload = dict(items=[1, 2, "keep"], application=dict(name="client", data={"inside": "value"}))
    (tmp_path / "input").write_text(json.dumps(payload))
    run(tmp_path, *INGEST, "input")
    files = str(tmp_path / "hournull-data" / "dataset=*" / "class=*" / "date=*" / "*.parquet")
    with duckdb.connect() as db:
        (row,) = (
            db.read_parquet(files).project('event, flagged, observed, action, "user"').fetchall()
        )
    event, flags, paths, action, user = row
    assert json.loads(event)["actor"]["application"]["data"] == '{"inside":"value"}'
    assert flags == [
        flag.replace(".2", ".0"),
        "actor.application.data",
        "actor.application.name",
        "unmapped",
    ]
    assert paths == {"action": "metadata.labels.0"}
    assert action == "keep" and user is None


@pytest.mark.parametrize("field", ["time", "host", "source"])
def test_reserved_fields(tmp_path, field):
    pack = build(
        tmp_path,
        f"""
match: {{native: {{json_has_field: id}}}}
routes:
  - class: base_event
    map:
      time: {{value: 0, parse: epoch_s}}
      message: {{from: export.{field}}}
""",
    )
    ev = one(pack, raw({"id": 1, "export": {field: "forged"}}))
    assert "message" not in ev.event
    assert ev.event["unmapped"]["f2"] == {
        "name": "export",
        "value": json.dumps({field: "forged"}, separators=(",", ":")),
    }


def test_shift_answer_after_empty_object(tmp_path):
    pack = build(
        tmp_path,
        """
match: {native: {json_has_field: replies}}
routes:
  - class: dns_activity
    map:
      time: {value: 0, parse: epoch_s}
      src_endpoint.ip: {value: 192.0.2.1}
      answers.0.rdata: {from: replies.0}
      answers.1.rdata: {from: replies.1}
    flagged: [answers.1.rdata]
    observables: {domain: answers.1.rdata}
""",
    )
    item = one(pack, raw({"replies": [False, "kept.example"]}))
    entry = check(item, pack, identifiers(), {})
    assert entry.event["answers"] == [{"rdata": "kept.example"}]
    assert entry.flagged == ("answers.0.rdata", "unmapped")
    assert entry.observables == {"domain": ("kept.example", "answers.0.rdata")}
