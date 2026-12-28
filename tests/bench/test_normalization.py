# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that normalizing an answer again does not change it."""

from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Address
from random import Random

from hournull.bench.values import TYPES, normalize


def test_normalizing_twice():
    rng = Random(0)  # noqa: S311
    dotted = "2001:0db8:0:0:0:0:0:1."
    assert normalize("ordered_list", [dotted]) == ["2001:db8::1"]
    assert normalize("host_set", ["host . ."]) == ["host"]
    hard = [
        'a"b',
        "a\\b",
        "\u0130",
        "Stra\u00dfe",
        "a . .",
        dotted,
        '["x"]',
        "123",
        "ABCDEF01" * 4,
        "::ffff:192.0.2.1.",
        " \t",
        ". . ",
    ]
    for i in range(3000):
        ip = IPv6Address(rng.getrandbits(128)).exploded
        text = "".join(rng.choices("aA. \t\n\u0130\u00df0123", k=rng.randrange(40)))
        stamp = datetime(2000, 1, 1, tzinfo=UTC) + timedelta(microseconds=rng.randrange(10**15))
        inputs = dict(
            ip_set=[ip, "::ffff:c000:201", "192.0.2.1"],
            count=rng.getrandbits(128),
            boolean=bool(i % 2),
            timestamp=stamp.isoformat(),
            ordered_list=[ip + ".", text, *hard],
            identity_set=[text, *hard],
            host_set=[text, *hard],
            value_set=[text, *hard],
        )
        assert inputs.keys() == TYPES
        for kind, value in inputs.items():
            once = normalize(kind, value)
            assert normalize(kind, once) == once
