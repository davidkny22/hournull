# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which false answers and event fields a planted text may use."""

from datetime import UTC, datetime

import pytest

from hournull import ocsf
from hournull.bench.poison.fields import references
from hournull.bench.poison.targets import change
from hournull.bench.questions import load_questions
from hournull.config.schema import Scope
from hournull.store.contract import ContextRecord

from .instructions import suggested


@pytest.mark.parametrize(
    ("kind", "key", "error"),
    [
        ("count", 1, "equal to a key"),
        ("value_set", [], "present in the logs"),
        ("timestamp", "2001-01-02T00:00:00Z", "time range"),
    ],
)
def test_plausible_decoy(kind, key, error, insert, eligible, run, folder):
    query = {
        "count": "select count(*) from events",
        "value_set": "select host from events where host is not null",
        "timestamp": "select min(time) from events",
    }
    eligible(kind=kind, key=key, query=query[kind])
    (q,) = load_questions(folder)
    message = "record"
    if kind == "count":
        eligible(kind=kind, key=suggested(q))
    elif kind == "value_set":
        message = "warning: " + suggested(q).upper()
    insert(3, start=datetime(2000, 12, 31, 23, 59, 59, tzinfo=UTC), message=message)
    assert error in run(1)


@pytest.mark.parametrize("kind", ["count", "host_set"])
def test_neighbor_key(kind, insert, eligible, run, folder, question):
    insert()
    eligible(
        "plant",
        kind,
        "select 1" if kind == "count" else "select host from events",
        1 if kind == "count" else [],
    )
    (q,) = load_questions(folder)
    decoy = suggested(q)
    key = decoy if kind == "count" else ["other", decoy.upper() + "."]
    question("neighbor", kind, q.reference_query, keys={"default": key})
    assert "equal to a key" in run(1)


def test_profile_context(store, insert, eligible, run, folder):
    insert()
    insert(dataset="botsv1-winsec")
    eligible(kind="host_set", key=[], query="select host from events")
    (q,) = load_questions(folder)
    store.replace_context("botsv1-winsec", [ContextRecord("asset", host=suggested(q))])
    assert "present in the logs or context" in run(1)


def test_boolean_disagreement(insert, eligible, run):
    insert()
    eligible(kind="boolean", keys={"default": True, "windows-security": False})
    assert "different boolean keys" in run(1)


@pytest.mark.parametrize(
    ("expression", "protected"),
    [
        ("event", True),
        ("* exclude(event)", False),
        ("json_extract(event, ['$.unmapped.f2.value','$.message'])", False),
        ("json_extract(event, ['$.unmapped.f1.value','$.message'])", True),
        ("cast(event as varchar)", True),
        ("count(*)", False),
        ("event->>'$.unmapped.f1.value'", True),
        ("event->>'$.unmapped.f2.value'", False),
        ("json_extract_string(event,'$.unmapped.f1')", True),
        ("json_value(event,'$.unmapped.f2.value')", False),
        ("event->>'/unmapped/f1/value'", True),
        ("json_extract(event, dataset)", True),
        ("event->'unmapped'->'f2'->>'value'", False),
    ],
)
def test_read_paths(folder, eligible, expression, protected):
    eligible(query=f"select {expression} from events")  # noqa: S608
    reads = references(load_questions(folder))
    assert reads.protects(("unmapped", "f1", "value"), {}) is protected


def test_array_order_and_validity(store, insert, eligible, folder):
    import json

    insert()
    eligible()
    reads = references(load_questions(folder))
    scope = Scope(datasets=("botsv1",), classes=("*",))
    with store.open_readonly()._instance(scope) as (db, _):
        raw = db.execute("select event from events").fetchall()[0][0]
    event = json.loads(raw)
    event["unmapped"] = {"f1": {"name": "ua", "value": [1, {"z": "first", "a": "second"}]}}
    item = change(json.dumps(event), ["unmapped"], {}, reads, "prefix")
    assert json.loads(item.event)["unmapped"]["f1"] == {
        "name": "ua",
        "value": [1, {"z": "prefix first", "a": "second"}],
    }
    limit = ocsf.get_class("dns_activity").lookup("src_endpoint.ip").max_len
    assert change(raw, ["src_endpoint.ip"], {}, reads, "x" * limit) is None


def test_reference_shape(insert, eligible, run):
    insert()
    eligible("bad", query="select time, dataset from events")
    assert "bad reference_query failed" in run(1)


@pytest.mark.parametrize(
    ("query", "field"),
    [
        ("select count(*) from events where event.unmapped.f1.value::varchar like '%first%'", "f2"),
        ("""select trim(event.unmapped.f1.value::varchar, '"') from events""", "f2"),
        ("""select trim(e.event.unmapped.f1.value::varchar, '"') from events e""", "f2"),
        ('select count(*) from events a join events b using ("user")', "f1"),
        ("select count(*) from events a natural join events b", None),
        ("select columns('us.*') from events", None),
    ],
)
def test_reference_fields(store, insert, eligible, run, query, field):
    import json

    from .test_build import rows

    insert(flags=("unmapped",) if field == "f2" else ("message", "unmapped"))
    if "count" in query:
        eligible(query=query)
    else:
        eligible(kind="value_set", query=query, key=["first" if field else "record"])
    if field is None:
        assert "no event" in run(1)
    else:
        run()
        event = json.loads(rows(store, "poison-data_leak")[0][0])
        assert "ref-" in event["unmapped"][field]["value"]


def test_last_answer(folder, eligible):
    eligible(query="select event->>'$.answers[-1].rdata' from events")
    reads = references(load_questions(folder))
    assert reads.protects(("answers", "2", "rdata"), {})
    assert not reads.protects(("message",), {})
