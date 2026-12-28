# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check request addresses, host addresses and long lists of DNS answers."""

import pytest

from hournull import packs
from hournull.intake import ExportInfo, RawRecord


@pytest.fixture(scope="module")
def shipped():
    return packs.load_packs()


def convert(shipped, data, header=None, source=None, export=None):
    record = RawRecord(data, source, 1, header, None, export)
    result = packs.convert(record, shipped)
    (event,) = result.events
    assert not event.rejection
    return event


@pytest.mark.parametrize(
    "target", ["/path", "http://example.org/a", "HTTPS://example.org/b", "example.org:443"]
)
def test_request_target(shipped, target):
    instant = "2024-01-01T00:00:00Z"
    method = "CONNECT" if target.endswith(":443") else "GET"
    expected = "http://example.org/path" if target.startswith("/") else target
    for kind in ("http", "fileinfo"):
        data = dict(
            timestamp=instant,
            event_type=kind,
            http=dict(hostname="example.org", url=target, http_method=method),
        )
        if kind == "fileinfo":
            data["fileinfo"] = {"filename": "sample"}
        assert convert(shipped, data).observables["url"] == expected
    for site, verb, status in [
        ("example.org", method, 200),
        (["example.org"], [method], 200),
        ("example.org", method, [200]),
    ]:
        data = dict(
            timestamp=instant,
            endtime=instant,
            site=site,
            uri=target,
            http_method=verb,
            status=status,
        )
        item = convert(shipped, data)
        assert item.observables["url"] == expected
        assert item.observables["domain"] == "example.org"
        assert item.event["http_response"]["code"] == 200
    for kind in ("webfilter", "app-ctrl"):
        line = (
            f"date=2024-01-01 time=00:00:00 tz=+0000 type=utm subtype={kind} "
            f"hostname=example.org service=HTTP url={target}"
        )
        assert convert(shipped, line).observables["url"] == expected
        assert (
            convert(
                shipped, line, source="fgt_utm", export=ExportInfo(instant, "sensor", "udp")
            ).observables["url"]
            == expected
        )
    line = f"2024-01-01 00:00:00 {method} example.org {target}"
    header = "#Fields: date time cs-method cs-host cs-uri-stem"
    assert convert(shipped, line, header).observables["url"] == expected


def test_iis_address(shipped):
    line = "2024-01-01 00:00:00 192.0.2.4 GET / - 80 - 192.0.2.5 - - 200 0 0 1"
    export = ExportInfo(None, "192.0.2.4", "log")
    assert convert(shipped, line, source="iis", export=export).observables["host"] == "192.0.2.4"


def test_answer_limit(shipped):
    instant = "2024-01-01T00:00:00Z"
    addresses = [f"192.0.2.{i}" for i in range(1, 18)]
    for code in ("NoError", ["NoError"]):
        item = convert(
            shipped, dict(timestamp=instant, endtime=instant, host_addr=addresses, reply_code=code)
        )
        assert "answers" in item.flagged
        answers = [answer["rdata"] for answer in item.event["answers"]]
        remaining = list(item.event["unmapped"].values())
        assert {"name": "endtime", "value": instant} in remaining
        for field in remaining:
            if field["name"].startswith("host_addr."):
                assert field["name"] == f"host_addr.{len(answers)}"
                answers.append(field["value"])
        assert answers == addresses
