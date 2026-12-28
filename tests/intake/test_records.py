# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Inspect how the import command stores incomplete and ambiguous records."""

import json

import duckdb
import pytest

from hournull.cli import main

STAMP = "2024-05-01T10:00:00Z"


def stored():
    """Return every published row, with its event decoded from JSON."""
    with duckdb.connect() as db:
        rows = db.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet")
        return [
            dict(
                zip(rows.columns, row, strict=True),
                event=json.loads(row[rows.columns.index("event")]),
            )
            for row in rows.fetchall()
        ]


def ingest(logs, *records):
    """Import records as JSON lines and return the published rows."""
    (logs / "input").write_text("\n".join(json.dumps(r) for r in records))
    assert main(["ingest", "--dataset", "logs", "logs"]) == 0
    return stored()


@pytest.mark.parametrize("proto", ["UDP", "TCP"])
@pytest.mark.parametrize("source,dest", [(52000, 53), (53, 52000), (53, 53)])
@pytest.mark.parametrize("shape", ["single", "multiple", "empty"])
def test_reply(logs, proto, source, dest, shape):
    dns = dict(type="answer", rrname="site.test", rrtype="A")
    if shape == "multiple":
        dns["answers"] = [
            dict(rrname="site.test", rrtype="A", ttl=5, rdata=ip)
            for ip in ("192.0.2.1", "192.0.2.2")
        ]
    elif shape == "single":
        dns["rdata"] = "192.0.2.1"
    client, server = "192.0.2.11", "192.0.2.53"
    first, second = (server, client) if source == 53 else (client, server)
    (row,) = ingest(
        logs,
        dict(
            timestamp=STAMP,
            event_type="dns",
            proto=proto,
            dns=dns,
            src_ip=first,
            dest_ip=second,
            src_port=source,
            dest_port=dest,
        ),
    )
    assert (row["src_ip"], row["dst_ip"]) == (client, server)
    event = row["event"]
    assert event["src_endpoint"] == dict(ip=client, port=dest if source == 53 else source)
    assert event["dst_endpoint"] == dict(ip=server, port=53)
    if shape == "multiple":
        assert event["answers"] == [
            dict(hostname="site.test", type="A", ttl=5, rdata=ip)
            for ip in ("192.0.2.1", "192.0.2.2")
        ]
        assert "answers" in row["flagged"]
    elif shape == "single":
        assert event["answers"] == [dict(type="A", rdata="192.0.2.1")]
    else:
        assert "answers" not in event


def test_partial_tls(logs):
    tls = dict(sni="site.test", ja3=dict(hash="partial"))
    (row,) = ingest(
        logs,
        dict(
            timestamp=STAMP,
            event_type="tls",
            tls=tls,
            src_ip="192.0.2.1",
            dest_ip="192.0.2.2",
            proto="TCP",
        ),
    )
    assert row["src_ip"] == "192.0.2.1"
    assert "tls" not in row["event"]
    fields = {v["name"]: v["value"] for v in row["event"]["unmapped"].values()}
    assert json.loads(fields["tls"]) == tls


@pytest.mark.parametrize("extra", [dict(lastrow=False), dict(result={"_raw": "other"})])
def test_native_rows(logs, extra):
    record = dict(at=STAMP, msg="first")
    rows = ingest(logs, dict(record, **extra), dict(record, msg="second"))
    assert sorted(row["event"]["message"] for row in rows) == ["first", "second"]


def test_export_boundaries(logs, capsys):
    footer = dict(preview=False, lastrow=True)
    result = dict(result={"_raw": json.dumps(dict(at=STAMP, msg="keep"))})
    rows = ingest(logs, footer, dict(footer, other=True), result, dict(result, other=1), footer)
    assert "Records read 3, malformed 2, converted 1" in capsys.readouterr().out
    assert [row["event"]["message"] for row in rows] == ["keep"]


@pytest.mark.parametrize("wrapper", ["line", "array", "export"])
def test_repeated_names(logs, wrapper):
    raw = (
        '{"at":"' + STAMP + '","msg":"first","msg":"next","msg":"last",'
        '"nested":{"key":1,"key.1":2,"key":3}}'
    )
    if wrapper == "array":
        raw = "[" + raw + "]"
    if wrapper == "export":
        raw = json.dumps({"result": {"_raw": raw}})
    (logs / "input").write_text(raw)
    assert main(["ingest", "--dataset", "logs", "logs"]) == 0
    (row,) = stored()
    assert row["event"]["message"] == "first"
    assert list(row["event"]["unmapped"].values()) == [
        dict(name="msg.1", value="next"),
        dict(name="msg.2", value="last"),
        dict(name="nested", value='{"key":1,"key.1":2,"key.2":3}'),
    ]


def test_whole_fields(logs):
    path = logs.parent / "packs/local.yaml"
    path.write_text(
        path.read_text().split("  - class:")[0]
        + """
  - class: dns_activity
    map:
      time: {from: at, parse: iso8601}
      src_endpoint: {from: client}
      answers: {from: replies}
      metadata.labels: {from: tags}
    flagged: [answers.1.rdata, metadata.labels.2]
    observables: {src_ip: src_endpoint.ip, action: answers.1.rdata, host: metadata.labels.2}
"""
    )
    (row,) = ingest(
        logs,
        dict(
            at=STAMP,
            extra="left",
            client=dict(ip="192.0.2.1", port="oops"),
            replies=[False, dict(rdata="keep", ttl="bad")],
            tags=[2, 3, "Host"],
        ),
    )
    event = row["event"]
    assert event["src_endpoint"] == {"ip": "192.0.2.1"}
    assert event["answers"] == [dict(rdata="keep")]
    assert event["metadata"]["labels"] == ["Host"]
    assert list(event["unmapped"].values()) == [
        dict(name=name, value=value)
        for name, value in [
            ("extra", "left"),
            ("client.port", "oops"),
            ("replies.0", False),
            ("replies.1.ttl", "bad"),
            ("tags.0", 2),
            ("tags.1", 3),
        ]
    ]
    assert row["flagged"] == ["answers.0.rdata", "metadata.labels.0", "unmapped"]
    assert (row["src_ip"], row["action"], row["host"]) == ("192.0.2.1", "keep", "host")
    assert row["observed"] == dict(
        src_ip="src_endpoint.ip", action="answers.0.rdata", host="metadata.labels.0"
    )


def test_long_native_row(logs):
    from hournull.intake.streams import HEAD_SIZE

    record = dict(result={"_raw": "x" * HEAD_SIZE}, at=STAMP, msg="native")
    rows = ingest(logs, record, dict(at=STAMP, msg="second"))
    assert sorted(row["event"]["message"] for row in rows) == ["native", "second"]


def test_nested_arrays(logs):
    path = logs.parent / "packs/local.yaml"
    path.write_text(
        path.read_text().split("  - class:")[0]
        + """
  - class: detection_finding
    map:
      time: {from: at, parse: iso8601}
      finding_info.uid: {value: report}
      evidences: {from: items}
    flagged: [evidences.1.src_endpoint.intermediate_ips.1]
    observables: {src_ip: evidences.1.src_endpoint.intermediate_ips.1}
"""
    )
    endpoint = dict(ip="192.0.2.1", intermediate_ips=[False, "192.0.2.15"])
    (row,) = ingest(logs, dict(at=STAMP, items=[1, dict(src_endpoint=endpoint)]))
    path = "evidences.0.src_endpoint.intermediate_ips.0"
    assert row["src_ip"] == "192.0.2.15"
    assert row["observed"] == {"src_ip": path}
    assert row["flagged"] == [path, "unmapped"]
    assert list(row["event"]["unmapped"].values()) == [
        dict(name="items.0", value=1),
        dict(name="items.1.src_endpoint.intermediate_ips.0", value=False),
    ]


@pytest.mark.parametrize("agent", ["client/1", None])
@pytest.mark.parametrize("identity", [{"type": "Unknown"}, {"type": "AWSService", "arn": "opaque"}])
def test_unidentified_caller(logs, agent, identity):
    record = dict(
        eventTime=STAMP,
        eventName="ListBuckets",
        eventSource="s3.amazonaws.com",
        sourceIPAddress="192.0.2.1",
        userIdentity=identity,
    )
    if agent:
        record["userAgent"] = agent
    (row,) = ingest(logs, record)
    event = row["event"]
    fields = {v["name"]: v["value"] for v in event["unmapped"].values()}
    assert json.loads(fields["userIdentity"]) == identity
    assert row["action"] == "ListBuckets"
    assert row["user"] is None
    if agent:
        assert row["class_uid"] == 6003
        assert event["actor"] == {"application": {"name": agent}}
        assert event["http_request"]["user_agent"] == agent
        assert "actor.application.name" in row["flagged"]
        assert "http_request.user_agent" in row["flagged"]
        assert row["src_ip"] == "192.0.2.1"
    else:
        assert row["class_uid"] == 0
        assert "actor" not in event
        assert fields["sourceIPAddress"] == "192.0.2.1"


@pytest.mark.parametrize(
    "identity,actor",
    [
        ({"invokedBy": "service.example"}, {"invoked_by": "service.example"}),
        ({"userName": "Alice"}, {"user": {"name": "Alice"}}),
        (
            {"type": "AssumedRole", "sessionContext": {"sessionIssuer": {"userName": "Role"}}},
            {"iam_role": {"name": "Role"}},
        ),
    ],
)
def test_identified_caller(logs, identity, actor):
    (row,) = ingest(
        logs,
        dict(
            eventTime=STAMP,
            eventName="ListBuckets",
            eventSource="s3.amazonaws.com",
            sourceIPAddress="192.0.2.1",
            userAgent="client/1",
            userIdentity=identity,
        ),
    )
    assert row["event"]["actor"] == actor
    assert "actor.application.name" not in row["flagged"]
