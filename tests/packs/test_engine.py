# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check how a pack selects a route, converts its fields and keeps the rest."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from hournull import ocsf
from hournull.intake import ExportInfo, RawRecord
from hournull.packs import ConvertedEvent, convert, load_pack, milliseconds
from hournull.packs.loading import COLUMNS


@pytest.fixture(scope="module")
def dns():
    return load_pack(Path(__file__).with_name("suricata.yaml"))


def raw(payload, kind=None, export=None, header=None):
    """Return a record with this payload on line 1."""
    return RawRecord(payload, kind, 1, header, None, export)


def one(pack, record):
    """Convert a record and return its only event."""
    result = convert(record, [pack])
    assert result.status == "converted"
    (event,) = result.events
    return event


def build(tmp_path, body):
    """Load a pack named local that has this body."""
    path = tmp_path / "pack.yaml"
    path.write_text("pack: local\nversion: 1\nocsf_version: 1.10.0\n" + body)
    return load_pack(path)


def test_suricata(dns):
    data = {
        "event_type": "dns",
        "timestamp": "2024-03-01T01:00:00.0000259+01:00",
        "src_ip": "::ffff:192.0.2.1",
        "dest_ip": "2001:0db8::2",
        "src_port": "20",
        "dest_port": 53,
        "dns": {
            "rrname": "EXAMPLE.NET.",
            "rrtype": "A",
            "answers": [{"kind": "A", "data": "192.0.2.2"}],
        },
        "msg": "ok",
        "extra": {"unknown": "data"},
    }
    ev = one(dns, raw(data))
    assert ev.instant == datetime(2024, 3, 1, microsecond=25, tzinfo=UTC)
    assert ev.original_time == data["timestamp"]
    assert ev.event == {
        "src_endpoint": {"ip": data["src_ip"], "port": 20},
        "dst_endpoint": {"ip": data["dest_ip"], "port": 53},
        "query": {"hostname": "example.net.", "type": "A"},
        "answers": [{"rdata": "192.0.2.2", "type": "A"}],
        "message": "ok",
        "unmapped": {
            "f1": {"name": "event_type", "value": "dns"},
            "f2": {"name": "extra", "value": '{"unknown":"data"}'},
        },
    }
    assert ev.flagged == ("query.hostname", "unmapped")
    assert ev.observables == {
        **dict.fromkeys(COLUMNS),
        "src_ip": "192.0.2.1",
        "dst_ip": "2001:db8::2",
        "domain": "example.net",
    }
    assert ev.observed == {
        "src_ip": "src_endpoint.ip",
        "dst_ip": "dst_endpoint.ip",
        "domain": "query.hostname",
    }
    assert ev.sources["answers.0.rdata"] == "dns.answers.0.data"
    assert ev.activity == "query" and ev.class_name == "dns_activity"


def test_routing(dns):
    data = {"event_type": "dns"}
    assert convert(raw(data, "other"), [dns]).status == "unmatched"
    assert convert(raw({}, "suricata"), [dns]).status == "unrouted"
    assert convert(raw({}), [dns]).status == "unmatched"
    assert convert(raw(data, "other"), [dns], force=dns.name).status == "converted"
    assert convert(raw({"event_type": "other"}), [dns]).status == "unrouted"
    with pytest.raises(ValueError, match="not found"):
        convert(raw(data), [dns], force="missing")


def test_prefix(tmp_path):
    pack = build(
        tmp_path,
        """
match: {splunk_sourcetype: [test]}
routes:
  - class: http_activity
    when: [{field: path, prefix: '/A'}, {field: id, prefix: 46}]
  - class: base_event
""",
    )
    for path, identifier, expected in [
        ("/A", 4624, "http_activity"),
        ("/Ab", "46", "http_activity"),
        ("/ab", 4624, "base_event"),
        ("a/A", 4624, "base_event"),
        ("/A", 146, "base_event"),
        (None, 46, "base_event"),
    ]:
        assert one(pack, raw({"path": path, "id": identifier}, "test")).class_name == expected


def test_short_host(tmp_path):
    pack = build(
        tmp_path,
        """
match: {splunk_sourcetype: [test]}
routes:
  - class: base_event
    map:
      device.hostname: {from: host, transform: [short_host]}
""",
    )
    for host, expected in [
        ("Server.example.org", "Server"),
        ("Single", "Single"),
        ("192.0.2.1", "192.0.2.1"),
        ("::FFFF:192.0.2.1", "::FFFF:192.0.2.1"),
        ("192.0.2.999", "192"),
    ]:
        assert one(pack, raw({"host": host}, "test")).event["device"]["hostname"] == expected
    assert one(pack, raw({"host": 1}, "test")).failed == {"device.hostname"}


def test_instants(dns):
    instants = [
        one(dns, raw({"event_type": "dns", "timestamp": "2024-05-01T00:00:00." + f + "Z"})).instant
        for f in ["123001", "123999"]
    ]
    assert [d.microsecond for d in instants] == [123001, 123999]
    assert milliseconds(instants[0]) == milliseconds(instants[1])
    assert milliseconds(datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=UTC)) == -1


def two(payload, export):
    for item in payload["items"]:
        yield ConvertedEvent(
            {"message": item}, export.time, datetime.fromisoformat(export.time), "dns_activity"
        )


def test_converter(tmp_path):
    pack = build(
        tmp_path, f"converter: {__name__}:two\nmatch: {{native: {{json_has_field: items}}}}"
    )
    export = ExportInfo("2020-01-01T00:00:00Z", None, None)
    result = convert(raw({"items": ["a", "b"]}, export=export), [pack])
    assert [e.event for e in result.events] == [{"message": "a"}, {"message": "b"}]


def test_conditions_and_activity(tmp_path):
    pack = build(
        tmp_path,
        """
match: {native: {line_matches: '^Security'}}
routes:
  - class: http_activity
    parse: w3c
    when:
      - {field: log, equals: Security}
      - {field: id, in: [4624]}
      - {field: absent, exists: false}
    activity: {from: method, transform: [upper]}
    map:
      time: {template: '{date} {time}', parse: {strptime: '%Y-%m-%d %H:%M:%S'}, tz: UTC}
      message: {template: '{host}/{path}', transform: [{default: fallback}]}
      severity_id: {value: 3}
  - class: dns_activity
    parse: {regex: '(?P<log>Security).*'}
    map: {message: {from: log}}
""",
    )
    for method, expected in [("get", "GET"), ("newmethod", "Other"), ("-", None)]:
        r = raw(
            f"Security 4624 {method} 2020-01-01 10:11:12 server -",
            header="#Fields: log id method date time host path",
        )
        ev = one(pack, r)
        assert ev.activity == expected
        assert ev.instant == datetime(2020, 1, 1, 10, 11, 12, tzinfo=UTC)
        assert ev.event["message"] == "fallback" and ev.event["severity_id"] == 3
        assert "host" not in {item["name"] for item in ev.event["unmapped"].values()}
    assert one(pack, raw("Security 1")).event["message"] == "Security"


def test_export_and_json(tmp_path):
    pack = build(
        tmp_path,
        """
match: {splunk_sourcetype: [audit]}
routes:
  - class: api_activity
    when: {field: id, equals: "4624"}
    map:
      time: {from: export.time, parse: iso8601}
      message: {template: '{export.host}/{export.source}'}
      api.request.data: {from: body}
      severity_id: {from: parts, transform: [{split: ','}, {index: 2}, {default: 1}]}
    flagged: [message]
""",
    )
    data = {"id": 4624, "body": {"a": [1]}, "parts": "a,b"}
    ev = one(pack, raw(data, "audit", ExportInfo("2020-01-01T00:00:00Z", "x", "y")))
    assert ev.event["message"] == "x/y" and ev.event["severity_id"] == 1
    assert ev.event["api"]["request"]["data"] == '{"a":[1]}'
    assert ev.flagged == ("message", "api.request.data", "unmapped")
    assert ev.instant == datetime(2020, 1, 1, tzinfo=UTC)


def test_salvage_and_rejection(dns):
    data = {
        "timestamp": "2020-01-01T01:02:03Z",
        "event_type": "dns",
        "src_port": "1_000",
        "src_ip": "fe80::1%interface",
        "dest_ip": "invalid",
    }
    ev = one(dns, raw(data))
    assert ev.observables["src_ip"] is ev.observables["dst_ip"] is None
    assert ev.event["dst_endpoint"]["ip"] == "invalid"
    assert ev.failed == {"src_endpoint.port"}
    ev.event["time"] = milliseconds(ev.instant)
    ocsf.fill(
        ev.event,
        class_name=ev.class_name,
        pack=dns.name,
        ocsf_version=dns.ocsf_version,
        original_time=ev.original_time,
        activity=ev.activity,
    )
    ocsf.salvage(ev.event, ev.sources, failed=ev.failed)
    assert ev.event["unmapped"]["f2"] == {"name": "src_port", "value": "1_000"}
    for bad in ["sensitive", "2020-01-01", None]:
        rejected = one(dns, raw(dict(data, timestamp=bad)))
        assert rejected.rejection and "sensitive" not in rejected.rejection


def test_leaf_preservation(dns):
    for i in range(300):
        extra = {f"key.{i}": [i, {"x": str(i)}]}
        data = {
            "event_type": "dns",
            "timestamp": "2020-01-01T01:02:03Z",
            "dns": {
                "rrname": str(i),
                "other": extra,
                "answers": [{"data": str(i), "ttl": i}, extra],
            },
            "dns.rrname": "literal",
            "extra": extra,
        }
        ev = one(dns, raw(data))
        assert ev.event["query"]["hostname"] == str(i)
        assert ev.event["answers"][0]["rdata"] == str(i)
        rest = list(ev.event["unmapped"].values())
        assert [item["name"] for item in rest] == [
            "event_type",
            "dns.other",
            "dns.answers.0.ttl",
            "dns.answers.1",
            "dns.rrname",
            "extra",
        ]
        assert [json.loads(rest[n]["value"]) for n in (1, 3, 5)] == [extra] * 3
        assert [rest[n]["value"] for n in (0, 2, 4)] == ["dns", i, "literal"]
        assert ev.original_time == data["timestamp"]
