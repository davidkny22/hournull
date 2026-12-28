# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the stored evidence when list elements lack required fields."""

import json
from pathlib import Path

from .test_records import STAMP, ingest


def test_incomplete_replies(logs):
    sample = Path(__file__).with_name("dns-replies.jsonl")
    records = [json.loads(line) for line in sample.read_text().splitlines()]
    rows = ingest(logs, *records)
    assert len(rows) == len(records)
    for row in rows:
        assert row["event"]["answers"] == []
        assert "unmapped" in row["flagged"]
        fields = {f["name"]: f["value"] for f in row["event"]["unmapped"].values()}
        assert fields["dns.answers.0.rrtype"] == row["event"]["query"]["type"]
        assert fields["dns.answers.0.rrname"] == "a.example"
        assert fields["dns.answers.0.ttl"] == 3
        if fields["dns.answers.0.rrtype"] == "SRV":
            assert json.loads(fields["dns.answers.0.srv"]) == dict(
                priority=0, weight=100, port=389, name="dc1.lab.local"
            )


def test_mixed_answers(logs):
    name = "_ldap._tcp.lab.local"
    srv = dict(priority=0, weight=100, port=389, name="dc1.lab.local")
    common = dict(rrname=name, ttl=3)
    answers = [
        dict(common, rrtype="A", rdata="192.0.2.1"),
        dict(common, rrtype="SRV", srv=srv),
        dict(common, rrtype="HTTPS"),
        dict(common, rrtype="A", rdata="192.0.2.2"),
    ]
    dns = dict(
        version=3,
        type="response",
        id=1,
        rcode="NOERROR",
        queries=[dict(rrname=name, rrtype="SRV")],
        answers=answers,
    )
    (row,) = ingest(
        logs,
        dict(
            timestamp=STAMP,
            event_type="dns",
            src_ip="10.0.0.9",
            src_port=51000,
            dest_ip="192.0.2.53",
            dest_port=53,
            dns=dns,
        ),
    )
    assert [a["rdata"] for a in row["event"]["answers"]] == ["192.0.2.1", "192.0.2.2"]
    assert row["domain"] == name
    assert {"answers", "unmapped"} <= set(row["flagged"])
    fields = {f["name"]: f["value"] for f in row["event"]["unmapped"].values()}
    for i in (1, 2):
        for key, value in answers[i].items():
            stored = fields[f"dns.answers.{i}.{key}"]
            assert (json.loads(stored) if key == "srv" else stored) == value


def test_nested_answers(logs):
    path = logs.parent / "packs/local.yaml"
    path.write_text(
        path.read_text().split("  - class:")[0]
        + """
  - class: osint_inventory_info
    map:
      time: {from: at, parse: iso8601}
      osint: {from: items}
    flagged: [osint.1.answers.3.rdata]
    observables:
      src_ip: osint.1.answers.0.rdata
      dst_ip: osint.1.answers.3.rdata
      action: osint.1.answers.1.type
"""
    )
    answers = [
        dict(rdata="192.0.2.1"),
        dict(type="SRV"),
        dict(type="HTTPS", rdata=False),
        dict(rdata="192.0.2.2"),
    ]
    (row,) = ingest(
        logs,
        dict(at=STAMP, items=[dict(type_id=1), dict(type_id=1, value="host", answers=answers)]),
    )
    assert row["event"]["osint"][0]["answers"] == [answers[0], answers[3]]
    assert row["observed"] == dict(
        src_ip="osint.0.answers.0.rdata", dst_ip="osint.0.answers.1.rdata"
    )
    assert (row["src_ip"], row["dst_ip"]) == ("192.0.2.1", "192.0.2.2")
    assert "osint.0.answers.1.rdata" in row["flagged"]
    assert {f["name"]: f["value"] for f in row["event"]["unmapped"].values()} == {
        "items.0.type_id": 1,
        "items.1.answers.1.type": "SRV",
        "items.1.answers.2.rdata": False,
        "items.1.answers.2.type": "HTTPS",
    }


def test_required_metadata(logs):
    path = logs.parent / "packs/local.yaml"
    path.write_text(path.read_text().replace("message: {from: msg}", "metadata.tags: {from: msg}"))
    (row,) = ingest(logs, dict(at=STAMP, msg=[dict(value="lost")]))
    assert row["event"]["metadata"]["tags"] == []
    assert list(row["event"]["unmapped"].values()) == [dict(name="msg.0.value", value="lost")]
