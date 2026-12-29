# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Verify the visible events and journal through the command."""

import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import duckdb
import pytest

from hournull.cli import _datasets_drop, main
from hournull.intake import journal, watch
from hournull.intake.opensearch import ledger

from .conftest import configure

CMD = ["ingest", "--source", "siem"]
ROOT = Path("hournull-data")
LOG = ROOT / "_ingested.jsonl"


def run(c):
    """Import the source from the start of the cluster and return the exit code."""
    return main([*CMD, "--since", c.start.isoformat()])


def doc(c, uid, offset=0, index="logs-a"):
    """Return a record of the simulated index, offset milliseconds after the start."""
    return (
        c.ms + offset,
        index,
        uid,
        {"at": c.start.isoformat(), "msg": uid, "_id": "private-record"},
    )


def messages():
    """Return the messages of all published events in order."""
    return sorted(
        json.loads(row[0])["message"]
        for row in duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet")
        .select("event")
        .fetchall()
    )


def test_late(cluster, capsys):
    c = cluster
    c.docs = [
        doc(c, "a"),
        doc(c, "a", index="logs-b"),
        (c.ms, "logs-b", "x", {}),
        (None, "logs-b", "y", {}),
    ]
    assert run(c) == 0
    out = capsys.readouterr().out
    assert "unmatched 1" in out and "without the time field '@timestamp': 1" in out
    assert messages() == ["a", "a"]
    c.docs.extend([doc(c, "late", 60000), doc(c, "b", 59999, index="logs-c")])
    assert main(CMD) == 0
    assert messages() == ["a", "a", "b", "late"]
    c.docs[2] = doc(c, "x", index="logs-b")
    c.docs.append(doc(c, "c"))
    assert run(c) == 0
    assert messages() == ["a", "a", "b", "c", "late"]
    assert not c.pits
    assert main(["datasets", "drop", "siem", "--yes"]) == 0
    assert not list((ROOT / "_sources/siem").glob("*")) and not LOG.read_bytes()
    assert run(c) == 0
    assert messages() == ["a", "a", "b", "c", "late", "x"]


@pytest.mark.parametrize("fault", ["omit_id", "omit_page_id"])
def test_search_without_id(cluster, fault):
    cluster.fault = fault
    cluster.docs = [doc(cluster, "first"), doc(cluster, "second", 60000)]
    assert run(cluster) == 0
    assert messages() == ["first", "second"]
    assert not cluster.pits


def test_full_saves(cluster, full_saves):
    c = cluster
    c.docs = [doc(c, "first")]
    assert run(c) == 0
    assert messages() == ["first"]
    ids = [p for p in (ROOT / "_sources/siem").iterdir() if p.is_file()]
    assert ids and all(map(full_saves.hold, ids))


def test_unanswered_ledger(cluster, unanswered, monkeypatch):
    c = cluster
    c.docs = [doc(c, "first")]
    replay = ledger.replay

    def silent(*args):
        monkeypatch.setattr(ledger, "replay", replay)
        with unanswered(".tmp"):
            replay(*args)

    monkeypatch.setattr(ledger, "replay", silent)
    assert run(c) == 1
    c.docs.append(doc(c, "second"))
    assert run(c) == 0
    assert messages() == ["first", "second"]


def test_unanswered_history(cluster, unanswered, monkeypatch):
    c = cluster
    c.docs = [doc(c, "first")]
    assert run(c) == 0
    recover = journal._recover
    calls = []

    def silent(*args):
        calls.append(args)
        # The first call belongs to the maintenance, the second reads what the source gave.
        if len(calls) != 2:
            return recover(*args)
        with unanswered("_ingested.jsonl"):
            return recover(*args)

    monkeypatch.setattr(journal, "_recover", silent)
    assert run(c) == 1
    assert run(c) == 0
    assert messages() == ["first"]


@pytest.mark.parametrize("ending,listing", [("siem", False), (".sqlite", False), ("siem", True)])
def test_drop_with_unanswered_source(cluster, unanswered, monkeypatch, ending, listing):
    c = cluster
    c.docs = [doc(c, "first")]
    assert run(c) == 0
    kept = Path("hournull-data/_sources/siem")
    assert list(kept.glob("*.sqlite"))
    remove = _datasets_drop.remove_sources

    def silent(*args):
        with unanswered(ending, listing=listing):
            remove(*args)

    with monkeypatch.context() as patch:
        patch.setattr(_datasets_drop, "remove_sources", silent)
        assert main(["datasets", "drop", "siem", "--yes"]) == 1
    assert main(["datasets", "drop", "siem", "--yes"]) == 0
    assert not list(kept.glob("*.sqlite"))


def test_close(cluster):
    c = cluster
    c.docs = [doc(c, "first")]
    assert run(c) == 0
    c.docs = [doc(c, "replacement")]
    assert run(c) == 0
    assert messages() == ["first"]
    c.now += timedelta(days=1)
    assert run(c) == 0
    assert messages() == ["first", "replacement"]
    assert not list((ROOT / "_sources/siem").glob("*.sqlite"))
    c.docs.append(doc(c, "too-late"))
    assert run(c) == 0
    assert messages() == ["first", "replacement"]


@pytest.mark.parametrize("setting", ["dataset", "index", "time_field"])
def test_change(cluster, setting, capsys):
    assert run(cluster) == 0
    before = len(cluster.calls)
    configure(cluster.url, "ca.pem", **{setting: "changed"})
    assert run(cluster) == 1
    error = capsys.readouterr().err
    assert f"changed {setting}." in error and "new source name" in error and "drop" in error
    assert len(cluster.calls) == before


def test_page_boundary_loses_no_record(cluster):
    c = cluster
    c.docs = [doc(c, str(i)) for i in range(1030)]
    c.fault = "page"
    assert run(c) == 1
    assert not LOG.exists() and not list(ROOT.rglob("*.tmp"))
    c.fault = ""
    assert run(c) == 0
    assert messages() == sorted(str(i) for i in range(1030))


@pytest.mark.parametrize(
    "fault",
    [
        "partial",
        "short",
        "timed_out",
        "terminated_early",
        "capped",
        "empty_id",
        "null_id",
        "numeric_id",
        "source",
        "login",
        "certificate",
    ],
)
def test_error(cluster, fault, capsys, monkeypatch):
    c = cluster
    c.docs = [doc(c, "a")]
    assert run(c) == 0
    before = LOG.read_bytes()
    c.docs.append((c.ms, "logs-a", "bad", None) if fault == "source" else doc(c, "b"))
    c.fault = fault
    if fault == "login":
        monkeypatch.setenv("HOURNULL_OS_PASSWORD", "invalid")
    if fault == "certificate":
        configure(c.url, "")
    assert run(c) == 1
    out = capsys.readouterr()
    assert "siem" in out.err
    if fault == "source":
        assert all(x in out.err for x in ("logs-a", "bad", "_source"))
    assert "private-" not in out.err + out.out
    assert LOG.read_bytes() == before and messages() == ["a"]
    assert not c.pits


def test_lock(cluster):
    with journal.source_lock(ROOT, "siem"):
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "hournull", *CMD], capture_output=True, timeout=30
        )
        assert result.returncode == 1 and b"lock" in result.stderr
        assert main(["datasets", "drop", "siem", "--yes"]) == 1


def test_follow(cluster, monkeypatch):
    c = cluster
    c.docs = [doc(c, "first")]
    ticks = []

    def sleep(seconds):
        ticks.append(seconds)
        if len(ticks) == 2:
            raise KeyboardInterrupt
        c.now += timedelta(days=1)
        c.docs.append(doc(c, "second"))

    monkeypatch.setattr(watch.time, "sleep", sleep)
    assert main([*CMD, "--since", c.start.isoformat(), "--follow"]) == 0
    assert messages() == ["first", "second"]
    assert len(ticks) == 2 and all(0 < s <= 10 for s in ticks)


def test_unchanged_minutes_are_not_read_again(endpoint):
    c = endpoint
    c.docs = [doc(c, str(i)) for i in range(2000)]
    assert main(CMD) == 0
    c.pages.clear()
    assert main(CMD) == 0
    if "HOURNULL_TEST_OS_URL" not in os.environ:
        assert len(json.loads(LOG.read_text().splitlines()[0])["slices"]) == 1440
        assert not c.pages


def test_boundaries_and_pack(cluster):
    c = cluster
    configure(c.url, "ca.pem", pack="local")
    # The pack can convert these records even when its match declines them.
    path = Path("packs/local.yaml")
    path.write_text(path.read_text().replace("json_has_field: at", "json_has_field: absent"))
    stamps = [
        c.ms - 1,
        c.ms,
        c.start.strftime("%Y-%m-%dT%H:%M:59.999999999Z"),
        (c.start + timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:00.000000000Z"),
        c.ms + 120000,
    ]
    c.docs = [
        (stamp, "logs-a", str(i), {"at": c.start.isoformat(), "msg": str(i), "@timestamp": stamp})
        for i, stamp in enumerate(stamps)
    ]
    assert run(c) == 0
    assert messages() == ["1", "2", "3"]
    assert json.loads(LOG.read_text())["backend"] == "duckdb"
    assert sorted(json.loads(LOG.read_text())["counts"].values()) == [1, 2]
    c.docs[1] = doc(c, "1", 60000)
    assert run(c) == 0
    assert messages() == ["1", "1", "2", "3"]


def test_drop_changed_destination(cluster, capsys):
    c = cluster
    c.docs = [doc(c, "first")]
    assert run(c) == 0
    configure(c.url, "ca.pem", dataset="other")
    assert main(["datasets", "drop", "other", "--yes"]) == 1
    assert "no dataset 'other'" in capsys.readouterr().err
    configure(c.url, "ca.pem")
    c.docs.append(doc(c, "second"))
    assert run(c) == 0
    assert messages() == ["first", "second"]


def test_since_without_offset(cluster):
    start = cluster.start.replace(tzinfo=None).isoformat()
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hournull", *CMD, "--since", start],
        env=dict(os.environ, TZ="EST5"),
        capture_output=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert LOG.exists() and json.loads(LOG.read_text().splitlines()[0])["slices"][0] == cluster.ms


def test_incomplete_minute(cluster):
    c = cluster
    with pytest.raises(SystemExit) as error:
        main([*CMD, "--since", (c.start + timedelta(seconds=1)).isoformat()])
    assert error.value.code == 2


def test_damaged_ledger(cluster, capsys):
    import sqlite3
    from contextlib import closing

    cluster.docs = [doc(cluster, "first")]
    assert run(cluster) == 0
    before = LOG.read_bytes()
    with closing(sqlite3.connect(next((ROOT / "_sources/siem").glob("*.sqlite")))) as db:
        db.execute("delete from ids")
        db.commit()
    cluster.docs.append(doc(cluster, "late"))
    assert run(cluster) == 1
    error = capsys.readouterr().err
    assert "stored record ids do not match the journal" in error
    assert "OpenSearch" not in error
    assert LOG.read_bytes() == before and messages() == ["first"]


def test_daily_merge(cluster, monkeypatch):
    c = cluster
    c.now = c.now.replace(hour=23, minute=59)
    c.start = c.now - timedelta(minutes=2)
    c.ms = int(c.start.timestamp()) * 1000
    c.docs = [doc(c, "first")]
    ticks = []

    def advance(delay):
        ticks.append(delay)
        if len(ticks) == 1:
            c.docs.append(doc(c, "late"))
        elif len(ticks) == 2:
            assert len(list(ROOT.rglob("part-*.parquet"))) == 2
            c.now += timedelta(minutes=1)
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", advance)
    assert main([*CMD, "--since", c.start.isoformat(), "--follow"]) == 0
    assert len(list(ROOT.rglob("merged-*.parquet"))) == 1
    assert messages() == ["first", "late"]


def test_competing_sources(cluster, monkeypatch, capsys):
    from hournull.store import DuckDBBackend

    config = Path("hournull.toml")
    config.write_text(
        config.read_text() + config.read_text().replace("[sources.siem]", "[sources.other]")
    )
    cluster.docs = [doc(cluster, "shared")]
    stage = DuckDBBackend.stage
    winner = []

    def race(*args):
        receipt = stage(*args)
        monkeypatch.setattr(DuckDBBackend, "stage", stage)
        winner.append(main(["ingest", "--source", "other", "--since", cluster.start.isoformat()]))
        return receipt

    monkeypatch.setattr(DuckDBBackend, "stage", race)
    assert run(cluster) == 1
    assert winner == [0]
    assert "no other source feeds" in capsys.readouterr().err
    assert messages() == ["shared"]
    assert not list(ROOT.rglob("*.tmp"))
