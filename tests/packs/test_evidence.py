# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check coverage against the leaves of independently generated source trees."""

import json
from collections import Counter
from itertools import count
from pathlib import Path

from hournull.intake import RawRecord
from hournull.packs import convert, load_pack
from hournull.packs.observables import canonical


def leaves(value):
    if isinstance(value, dict):
        for child in value.values():
            yield from leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from leaves(child)
    else:
        yield value


def test_every_leaf():
    pack = load_pack(Path(__file__).with_name("suricata.yaml"))
    labels = count()

    def leaf():
        return f"field-{next(labels)}"

    for shape in range(256):
        answers = [{"data": leaf(), "extra": [leaf(), {leaf(): leaf()}]} for _ in range(shape % 4)]
        dns = {"rrname": leaf(), "answers": answers}
        if shape & 4:
            dns["rrtype"] = leaf()
        if shape & 8:
            dns["extra"] = {leaf(): [leaf(), leaf()]}
        data = {"event_type": "dns", "timestamp": "2020-01-01T00:00:00Z", "dns": dns}
        if shape & 16:
            data["dns.rrname"] = leaf()
        if shape & 32:
            data["msg"] = leaf()
        if shape & 64:
            data["unknown"] = [leaf(), leaf()]
        if shape & 128:
            data = {"other": leaf(), **data}
        expected = Counter(leaves(data))
        result = convert(RawRecord(data, None, 1, None, None, None), [pack])
        (event,) = result.events
        mapped = {k: v for k, v in event.event.items() if k != "unmapped"}
        actual = Counter(leaves(mapped))
        actual[event.original_time] += 1
        for pair in event.event["unmapped"].values():
            value = pair["value"]
            if value.startswith(("[", "{")):
                value = json.loads(value)
            actual.update(leaves(value))
        assert actual == expected


def test_columns():
    assert canonical("identity", "  Stra\u00dfe ") == "strasse"
    assert canonical("hostname", "Server.") == "server"
    assert canonical("text", "Case.") == "Case."
    assert canonical("hex", "Fe01") == "fe01"
    assert canonical("hex", "0x01") is None
    assert canonical("hex", "") is None
    assert canonical("ip", "fe80::1%eth0") is None
    assert canonical("ip", "::ffff:c000:201") == "192.0.2.1"
    assert canonical("ip", 0) is None
