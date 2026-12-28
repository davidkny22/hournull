# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json

import duckdb
import pytest

from hournull.evidence import occurs
from hournull.store import DuckDBBackend
from hournull.store.evidence import exists

from .test_store import event, put


def test_evidence_matches_full_scan():
    values = [f"node-{i:04d}" for i in range(990)]
    hard = [
        ('a"b', "value_set", True),
        ("a\\b", "value_set", True),
        ("\u00e9", "value_set", True),
        ("i\u0307", "identity_set", True),
        ("strasse", "host_set", True),
        ("2001:db8::1", "ip_set", True),
        ("2001:db8::2", "ordered_list", True),
        ("192.0.2.1", "ip_set", True),
        ("nested", "value_set", True),
        ("99532", "value_set", True),
        ("9953", "value_set", False),
        ("hidden", "value_set", False),
        ("secret", "value_set", False),
        ("true", "value_set", True),
        ("123.0", "value_set", True),
        ("false", "value_set", False),
        ("\u03c3", "identity_set", True),
        ("green", "value_set", True),
        ("2001:0db8:0:0:0:0:0:2.", "ordered_list", True),
        ("only-context", "host_set", True),
    ]
    docs = [
        json.dumps({"host": values}),
        json.dumps(['a"b', "a\\b", "\u00e9", "\u0130", "Stra\u00dfe"]),
        json.dumps(["2001:0db8:0:0:0:0:0:1", "2001:0db8:0:0:0:0:0:2.", "::ffff:c000:201"]),
        json.dumps({"hidden": json.dumps({"x": "nested"})}),
        "[99532,true,1.23e2]",
        json.dumps(["\u03a3"], ensure_ascii=False),
        json.dumps(
            {
                "$untrusted": {
                    "value": "green",
                    "annotation": "secret",
                }
            }
        ),
    ]
    cases = (
        hard
        + [(v, "host_set", True) for v in values]
        + [(v + "x", "host_set", False) for v in values]
    )
    with duckdb.connect() as db:
        db.execute("create table events(event json); create table context(host varchar)")
        db.executemany("insert into events values (?)", [(v,) for v in docs])
        db.execute("insert into context values ('only-context')")
        full = (
            db.execute("select event from events").fetchall()
            + db.execute("select * from context").fetchall()
        )
        for value, kind, expected in cases:
            assert occurs(value, kind, full) is expected, value
            assert exists(db, value, kind) is expected, value


@pytest.mark.parametrize("value", ['a"b', "a\\b"])
def test_escaped_ascii(tmp_path, value):
    backend = DuckDBBackend(tmp_path)
    item = event()
    item.event["message"] = value
    put(backend, item)
    assert backend.open_readonly().value_exists(value, "value_set", ["logs"])
