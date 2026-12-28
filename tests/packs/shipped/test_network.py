# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the shipped packs for web, DNS, firewall and network sensor logs."""

import gzip
import json
import os
from collections import Counter, defaultdict
from io import BytesIO
from itertools import batched, islice
from pathlib import Path

import pytest

from hournull import ocsf, packs
from hournull.intake import ExportInfo, RawRecord, open_records
from hournull.packs import routing
from tests.reference import reference

HERE = Path(__file__).parent
CASES = [(p.stem, row) for p in sorted(HERE.glob("*.json")) for row in json.loads(p.read_bytes())]


@pytest.fixture(scope="module")
def shipped():
    return packs.load_packs()


def finish(event, pack):
    assert event.rejection is None
    event.event["time"] = packs.milliseconds(event.instant)
    ocsf.fill(
        event.event,
        class_name=event.class_name,
        pack=pack.name,
        ocsf_version=pack.ocsf_version,
        original_time=event.original_time,
        activity=event.activity,
    )
    before = len(event.event.get("unmapped", {}))
    errors = ocsf.salvage(event.event, event.sources, failed=event.failed)
    return errors, len(event.event.get("unmapped", {})) - before


@pytest.mark.parametrize(("name", "case"), CASES, ids=[f"{n}-{c['line']}" for n, c in CASES])
def test_export(shipped, tmp_path, name, case):
    path = tmp_path / "export.json"
    path.write_text(json.dumps({"result": case["result"]}), encoding="ascii")
    with open_records(path) as (_, records):
        (record,) = records
    result = packs.convert(record, shipped)
    assert result.status == "converted"
    assert result.pack.name == name
    (event,) = result.events
    assert finish(event, result.pack) == ([], 0)
    assert event.event == case["expected"]
    raw = case["result"]["_raw"]
    action = None
    if name == "iis":
        action = raw.split()[3]
    elif name == "fortigate":
        pairs = dict(token.split("=", 1) for token in raw.split() if "=" in token)
        action = pairs["virus"].strip('"') if "virus" in pairs else pairs.get("action")
    else:
        source = json.loads(raw)
        if name == "splunk-stream":
            action = source.get("http_method")
            if "query_type" in source and "reply_code" not in source:
                action = source["query_type"][0]
        elif source["event_type"] == "alert":
            action = source["alert"]["signature"]
        elif source.get("dns", {}).get("type") == "query":
            action = source["dns"]["rrtype"]
        else:
            action = source.get("http", {}).get("http_method")
    assert event.observables["action"] == action
    assert "unmapped" in event.flagged
    for key in ("url", "user", "domain"):
        if key in event.observed:
            target = event.observed[key]
            assert any(target == p or target.startswith(p + ".") for p in event.flagged)
    if name != "iis":
        native = record.payload
        if name == "fortigate":
            native = native[native.index("date=") :].rstrip() + " tz=+0000"
        converted = packs.convert(RawRecord(native, None, 1, None, None, None), shipped)
        assert converted.pack.name == name
        (item,) = converted.events
        assert finish(item, converted.pack) == ([], 0)
        assert item.event["class_uid"] == case["expected"]["class_uid"]
        assert item.observables == event.observables


@pytest.mark.slow
def test_http_method(shipped):
    root = os.getenv("HOURNULL_TEST_DATA")
    if not root:
        pytest.skip("Set HOURNULL_TEST_DATA to the folder that hournull datasets fetch fills.")
    path = Path(root) / "botsv1" / "botsv1.suricata.json.gz"
    with open_records(path) as (_, records):
        record = next(
            r
            for r in records
            if r.payload.get("event_type") == "http" and r.payload["http"].get("http_method")
        )
    method = record.payload["http"]["http_method"]
    (event,) = packs.convert(record, shipped).events
    assert event.observables["action"] == method


def test_reordered_columns(shipped, tmp_path):
    path = tmp_path / "requests.log"
    path.write_text(
        "#Fields: time cs-method cs-uri-stem date cs-host cs-uri-query s-port\n"
        "11:22:33 GET /a 2020-01-01 example.org x=1 443\n"
        "#Fields: cs-uri-stem date time cs-method\n"
        "/b 2020-01-01 11:22:34 HEAD\n",
        encoding="ascii",
    )
    with open_records(path) as (_, records):
        urls = []
        for record in records:
            result = packs.convert(record, shipped)
            (event,) = result.events
            assert finish(event, result.pack) == ([], 0)
            urls.append(event.observables["url"])
    assert urls == ["https://example.org/a?x=1", "/b"]


def test_native_traffic(shipped):
    line = (
        'date=2024-03-02 time=01:02:03 tz=+0000 type="traffic" action=deny '
        'srcip=192.0.2.4 dstip=192.0.2.5 dstport=443 user="EXAMPLE\\Pat"'
    )
    result = packs.convert(RawRecord(line, None, 1, None, None, None), shipped)
    (event,) = result.events
    assert finish(event, result.pack) == ([], 0)
    assert event.instant.isoformat() == "2024-03-02T01:02:03+00:00"
    assert event.event["src_endpoint"]["owner"] == {"name": "Pat", "domain": "EXAMPLE"}
    assert event.observables["user"] == "pat"
    assert event.event["status_id"] == 2
    assert event.event["type_uid"] == 400106


@pytest.mark.parametrize("subtype", ["ips", "virus"])
@pytest.mark.parametrize("export", [None, ExportInfo("2024-07-01T09:30:00Z", "sensor", "udp")])
@pytest.mark.parametrize("message", ["File reached uncompressed size limit.", None])
def test_unnamed_finding(shipped, subtype, export, message):
    line = (
        f"date=2024-07-01 time=08:30:00 devname=monitor logid=0262008961 type=utm "
        f"subtype={subtype} eventtype=scanerror srcip=192.0.2.1 dstip=192.0.2.2"
    )
    if message:
        line += f' msg="{message}"'
    if subtype == "virus":
        line += ' filename="archive.zip"'
    if not export:
        line += " tz=+0000"
    record = RawRecord(line, "fgt_utm" if export else None, 1, None, None, export)
    result = packs.convert(record, shipped)
    (item,) = result.events
    assert finish(item, result.pack) == ([], 0)
    assert item.event["finding_info"] == {"title": message or "scanerror", "uid": "0262008961"}
    assert "finding_info" in item.flagged
    assert item.event["type_uid"] == 200401
    assert item.instant.hour == (9 if export else 8)
    if subtype == "virus":
        assert item.event["evidences"][0]["file"]["name"] == "archive.zip"


@pytest.mark.slow
@pytest.mark.parametrize(
    "source", ["iis", "fgt_event", "fgt_utm", "stream-http", "stream-dns", "suricata"]
)
def test_sample(shipped, source, monkeypatch):
    root = os.getenv("HOURNULL_TEST_DATA")
    if not root:
        pytest.skip("Set HOURNULL_TEST_DATA to the folder that hournull datasets fetch fills.")
    path = Path(root) / "botsv1" / f"botsv1.{source}.json.gz"
    stride = 5 if source in {"suricata", "stream-dns"} else 1
    routes = {id(r): i for p in shipped for i, r in enumerate(p.routes, 1)}
    counts = defaultdict(Counter)
    original = routing.convert_route

    def trace(route, fields):
        nonlocal number
        number = routes[id(route)]
        return original(route, fields)

    monkeypatch.setattr(routing, "convert_route", trace)
    unrouted = []
    failures = Counter()
    first = {}
    with open_records(path) as (reader, _), gzip.open(path) as stream:
        sample = islice(stream, stride - 1, None, stride)
        index = 0
        # Feed bounded batches of complete export rows to the selected reader.
        for batch in batched(sample, 256):
            for raw in reader.records(BytesIO(b"".join(batch))):
                index += stride
                number = 0
                assert raw.malformed is None
                result = packs.convert(raw, shipped)
                row = counts[number]
                row["records"] += 1
                if result.status == "unrouted":
                    unrouted.append(index)
                    continue
                assert result.status == "converted"
                (item,) = result.events
                row["events"] += 1
                errors, moved = finish(item, result.pack)
                row["rejected"] += bool(errors)
                row["salvaged"] += moved
                failures.update(errors)
                for issue in errors:
                    first.setdefault(issue, index)
                if moved:
                    failures.update(
                        f["name"] for f in list(item.event["unmapped"].values())[-moved:]
                    )
    for number, row in sorted(counts.items()):
        print(
            source,
            number or "unrouted",
            *(row[k] for k in ("records", "events", "rejected", "salvaged")),
        )
    assert unrouted == reference["botsv1"]["unrouted"].get(source, [])
    assert index > 0
    assert not failures, (failures, first)
