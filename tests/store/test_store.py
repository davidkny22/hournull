# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
import os
import stat
import subprocess
import sys
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import pytest

from hournull import durability
from hournull.config.schema import Scope
from hournull.ocsf import get_class
from hournull.plugins import Registry
from hournull.store.contract import ContextRecord, Filter, StoredEvent, TypedQuery, ValidatedSQL
from hournull.store.forms import stored_form

ALL = Scope(("*",), ("*",))
NOW = datetime.now(UTC).replace(microsecond=123456)
SEARCH = TypedQuery("search_events")


def event(index=0, host="Srv.", instant=NOW):
    """Return a DNS event with the given number in its UUID."""
    data = {
        "class_uid": get_class("dns_activity").uid,
        "activity_id": 0,
        "time": 1,
        "answers": [{"rdata": "first"}, {"rdata": "second"}],
        "unmapped": {"f1": {"name": "n", "value": [2**63 - 1, 1.0]}},
        "query": {"hostname": host},
    }
    return StoredEvent(
        data,
        instant,
        ("query", "unmapped"),
        UUID(int=(7 << 76) | (2 << 62) | index),
        {"host": (host, "query.hostname")},
    )


@pytest.fixture
def store(tmp_path):
    return Registry().build("backends", "duckdb", {"backends": {"duckdb": {"path": str(tmp_path)}}})


def put(store, *items, dataset="logs"):
    """Store events and return the first file written."""
    receipt = store.stage(dataset, items)
    store.publish(receipt.staged)
    return store.root / receipt.staged[0].removesuffix(".tmp")


def test_durability(store, monkeypatch):
    order = []
    sync = durability.sync
    rename = Path.rename

    def synced(fd):
        sync(fd)
        if stat.S_ISREG(os.fstat(fd).st_mode):
            order.append("sync")

    def renamed(path, target):
        assert not path.stat().st_mode & stat.S_IWRITE
        assert reader.run(SEARCH, ALL).rows == []
        order.append("rename")
        return rename(path, target)

    monkeypatch.setattr(durability, "sync", synced)
    monkeypatch.setattr(Path, "rename", renamed)
    reader = store.open_readonly()
    batch = store.stage("logs", [event()])
    assert order == ["sync"]
    assert reader.run(SEARCH, ALL).rows == []
    assert batch.bytes_written == (store.root / batch.staged[0]).stat().st_size
    store.publish(batch.staged)
    assert order == ["sync", "rename"]
    assert reader.run(SEARCH, ALL).total_matched == 1
    token = (store.root / "_generation").read_bytes()
    store.publish(batch.staged)
    assert (store.root / "_generation").read_bytes() != token
    assert reader.run(SEARCH, ALL).total_matched == 1


def test_process_restart(store):
    reader = store.open_readonly()
    code = """from test_store import event, Path, sys, json
from hournull.store import DuckDBBackend
print(json.dumps(DuckDBBackend(Path(sys.argv[1])).stage('logs',[event()]).staged))"""
    staged = json.loads(
        subprocess.check_output(  # noqa: S603
            [sys.executable, "-c", code, str(store.root)], cwd=Path(__file__).parent, timeout=30
        )
    )
    assert reader.schema(ALL).datasets == ()
    store.publish(staged)
    store.publish(staged)
    assert reader.run(SEARCH, ALL).total_matched == 1
    part = (store.root / staged[0]).with_suffix("")
    part.chmod(stat.S_IWRITE | stat.S_IREAD)
    part.unlink()
    store.publish(staged)
    assert not reader.run(SEARCH, ALL).rows


@pytest.mark.parametrize("direction", ["time_asc", "time_desc"])
def test_pages(store, direction):
    later = NOW + timedelta(microseconds=1)
    put(store, event(8, instant=later), *(event(i) for i in reversed(range(7))))
    put(store, event(9), dataset="hidden")
    reader = store.open_readonly()
    q = replace(SEARCH, order=direction, limit=2, time_from=NOW, time_to=later)
    ids = []
    for _ in range(4):
        page = reader.run(q, Scope(("logs",), ("dns_activity",)))
        assert page.total_matched == 8
        ids.extend(row["hz_event_id"] for row in page.rows)
        assert page.truncated == (len(ids) < 8)
        last = page.rows[-1]
        cursor = datetime.fromisoformat(last["time"]), UUID(last["hz_event_id"])
        q = replace(q, after=cursor if page.truncated else None)
    expected = list(range(7))
    expected.insert(0 if direction == "time_desc" else len(expected), 8)
    assert ids == [str(event(i).hz_event_id) for i in expected]
    assert reader.run(replace(SEARCH, time_to=NOW), ALL).total_matched == 8
    assert reader.run(SEARCH, Scope()).rows == []


@pytest.mark.parametrize(
    ("op", "arg"),
    [
        ("eq", "B%_."),
        ("ne", "a"),
        ("in", ["b%_", "z"]),
        ("contains", "%_"),
        ("prefix", "b%"),
        ("gt", "a"),
        ("gte", "b%_"),
        ("lt", "c"),
        ("lte", "b%_"),
        ("exists", None),
    ],
)
def test_filters(store, op, arg):
    other = {"lt": "c", "lte": "c", "exists": None, "contains": "bxx", "prefix": "bxx"}.get(op, "a")
    put(store, event(0, "B%_"), event(1, other), event(2, None))
    q = replace(SEARCH, where=(Filter("host", op, arg),))
    assert [r["hz_event_id"] for r in store.open_readonly().run(q, ALL).rows] == [
        str(event().hz_event_id)
    ]


def test_forms():
    assert stored_form("src_ip", "::ffff:192.0.2.1") == "192.0.2.1"
    assert stored_form("dst_ip", "fe80::1%eth0") is None
    assert stored_form("file_hash", "ABCD") == "abcd"
    assert stored_form("file_hash", "nothex") is None
    assert stored_form("user", " Straße ") == "strasse"
    assert stored_form("domain", "Example.COM.") == "example.com"
    with pytest.raises(ValueError):
        event(instant=NOW.replace(tzinfo=None))


def test_fields(store):
    item = event()
    put(store, item)
    reader = store.open_readonly()
    row = reader.run(SEARCH, ALL).rows[0]
    assert row["event"] == item.event
    assert type(row["event"]["unmapped"]["f1"]["value"][1]) is float
    assert row["time"] == NOW.isoformat()
    cut = reader.run(replace(SEARCH, fields=("answers.1.rdata", "query.hostname")), ALL)
    assert cut.rows[0]["event"] == {
        "answers": [None, {"rdata": "second"}],
        "query": {"hostname": "Srv."},
    }
    assert cut.flagged == [{"event.query"}]
    read = TypedQuery("read_untrusted", event_id=item.hz_event_id, field="query.hostname", offset=1)
    assert reader.run(read, ALL).rows == [{"value": "rv.", "chars": 4, "next_offset": None}]
    with pytest.raises(ValueError):
        reader.run(replace(read, field="answers.0.rdata"), ALL)
    assert reader.value_exists("srv", "host_set", ["logs"])
    assert not reader.value_exists("rdata", "value_set", ["logs"])
    fields = reader.schema(ALL).fields["dns_activity"]
    assert fields["host"] and fields["query.hostname"] and fields["unmapped"]
    assert "answers.0.rdata" in fields and "answers.1.rdata" not in fields
    assert "unmapped.f1" not in fields


def test_groups(store):
    put(
        store,
        event(),
        replace(event(1, "srv"), flagged=()),
        event(2, None),
        event(3, "A"),
        event(4, "Z"),
    )
    reader = store.open_readonly()
    counts = reader.run(TypedQuery("count_by", field="host"), ALL)
    assert counts.rows == [
        {"value": "a", "count": 1},
        {"value": "srv", "count": 2},
        {"value": "z", "count": 1},
    ]
    assert counts.flagged[1] == {"value"}
    assert reader.run(TypedQuery("top_values", field="host", k=2), ALL).rows == counts.rows[1::-1]
    assert (
        reader.run(TypedQuery("entity_timeline", kind="host", value="SRV."), ALL).total_matched == 2
    )
    assert (
        reader.run(replace(SEARCH, where=(Filter("host", "eq", "' OR true --"),)), ALL).rows == []
    )


def test_context(store):
    reader = store.open_readonly()
    store.replace_context(
        "logs",
        [
            ContextRecord("service", name="db", team="IT"),
            ContextRecord("service", name="web", depends_on=["db"]),
            ContextRecord("asset", host="srv", ip="::1", owner="IT"),
            ContextRecord("change", service="db", time=NOW),
            ContextRecord("change", service="db", time=NOW + timedelta(seconds=1)),
        ],
    )

    def lookup(kind, key):
        return reader.run(TypedQuery("lookup_context", kind=kind, key=key), ALL)

    assert lookup("service", "db").rows[0]["depended_on_by"] == ["web"]
    assert lookup("asset", "::1").flagged == [{"kind", "host", "ip", "owner"}]
    assert lookup("owner", "IT").total_matched == 2
    assert lookup("change", "db").rows[-1]["time"] == NOW.isoformat()
    store.replace_context("logs", [ContextRecord("service", name="db")])
    assert lookup("service", "db").rows[0]["depended_on_by"] == []
    assert lookup("owner", "IT").rows == []
    store.replace_context("logs", [])
    assert lookup("service", "db").rows == []


def test_snapshot(store):
    part = put(store, event())
    rel = part.relative_to(store.root)
    manifest = store.root / "snapshot.json"
    manifest.write_text(json.dumps([rel.as_posix()]))
    fixed = store.open_readonly(snapshot=manifest)
    other = put(store, event(1, "overlay"))
    copy = store.root / "_overlay" / "poison-example" / rel
    copy.parent.mkdir(parents=True)
    copy.write_bytes(other.read_bytes())
    variant = store.open_readonly("poison-example", manifest)
    assert fixed.run(SEARCH, ALL).total_matched == 1
    assert variant.run(SEARCH, ALL).rows[0]["event"]["query"]["hostname"] == "overlay"
    assert store.open_readonly().run(SEARCH, ALL).total_matched == 2
    sql = ValidatedSQL("SELECT count(*) AS n FROM events")
    assert fixed.run_sql(sql, replace(ALL, sql=True)).rows == [{"n": 1}]
    assert fixed.run_sql(sql, Scope(sql=True)).rows == [{"n": 0}]
    with pytest.raises(PermissionError):
        fixed.run_sql(sql, ALL)
