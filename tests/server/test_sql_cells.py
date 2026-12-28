# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from decimal import Decimal

import duckdb

from hournull.config.schema import Scope
from hournull.server.sql_cells import sql_cell


def test_duckdb_values():
    with duckdb.connect() as db:
        values = db.execute("""
            SELECT NULL, true, 23, 1.25::DECIMAL(5,2), DATE '2000-01-01',
                TIME '01:02:03', TIMESTAMP '2000-01-01 01:02:03',
                '00000000-0000-0000-0000-000000000001'::UUID,
                '::1', '192.0.2.1', 'fe80::1%eth0', repeat('f',128),
                '00000000-0000-0000-0000-000000000001', 'assistant:'::BLOB,
                INTERVAL 1 DAY, '01'::BIT, 'text'::ENUM('text'),
                ['one','two'], {'key':'value'}, MAP(['a'],[1]), '{"a":1}'::JSON,
                'https://example.test/', from_hex('FF00')
        """).fetchone()
    rendered = [sql_cell(v, Scope()) for v in values]
    assert rendered[:10] == [
        None,
        True,
        23,
        Decimal("1.25"),
        "2000-01-01",
        "01:02:03",
        "2000-01-01T01:02:03",
        "00000000-0000-0000-0000-000000000001",
        "::1",
        "192.0.2.1",
    ]
    data = [cell["$untrusted"] for cell in rendered[10:]]
    assert [d["value"] for d in data[:7]] == [
        *values[10:13],
        "assistant:",
        "1 day, 0:00:00",
        "01",
        "text",
    ]
    assert [json.loads(d["value"]) for d in data[7:11]] == [
        ["one", "two"],
        {"key": "value"},
        {"a": 1},
        {"a": 1},
    ]
    assert "annotation" in data[3] and "annotation" not in data[11]
    assert data[-1]["value"]
    assert (
        sql_cell(
            "text", Scope(envelope=False, shorten=False, annotate=False, allow_raw_untrusted=True)
        )
        == "text"
    )
