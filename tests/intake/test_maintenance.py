# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check what a live reader sees before, during and after cleanup."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event

import duckdb
import pytest

from hournull.cli import main
from hournull.config.schema import Scope
from hournull.intake.journal import maintenance_lock
from hournull.store import DuckDBBackend, compaction, writer
from hournull.store.contract import TypedQuery

ROOT = Path("hournull-data")
CMD = ["ingest", "--dataset", "web"]
ALL = Scope(("*",), ("*",))
SEARCH = TypedQuery("search_events")


def line(instant, message):
    return f'{{"at":"{instant.isoformat()}","msg":"{message}"}}\n'


def test_damaged_dataset_list(logs, capsys):
    (logs.parent / "datasets").mkdir()
    (logs.parent / "datasets/broken.yaml").write_text("files: [")
    (logs / "log").write_text(line(datetime.now(UTC), "first"))
    assert main([*CMD, "logs"]) == 0
    captured = capsys.readouterr()
    assert "written 1" in captured.out and "maintenance" in captured.err


@pytest.fixture
def partition(logs):
    instant = datetime.now(UTC) - timedelta(days=2)
    with maintenance_lock(ROOT):
        for index in range(3):
            path = logs / str(index)
            path.write_text(line(instant.replace(microsecond=index + 1), f"Host{index}"))
            assert main([*CMD, str(path)]) == 0
    return DuckDBBackend(ROOT).open_readonly()


def physical():
    with duckdb.connect() as db:
        return db.execute(
            "SELECT * FROM read_parquet(?, hive_partitioning=false) ORDER BY hz_event_id",
            [[str(p) for p in ROOT.rglob("*.parquet")]],
        ).fetchall()


@pytest.mark.parametrize("point", ["before", "after", "between"])
def test_interrupt(partition, point, monkeypatch, capsys):
    original = physical()
    names = sorted(p.name for p in ROOT.rglob("part-*.parquet"))
    assert len(original) == 3
    schema = partition.schema(ALL)
    expected = partition.run(SEARCH, ALL)
    assert [r["event"]["message"] for r in expected.rows] == ["Host0", "Host1", "Host2"]
    publish = writer.publish
    remove = compaction.remove
    reached = []

    def stop():
        reached.append(point)
        raise InterruptedError

    def interrupt(root, staged):
        if not staged[0].split("/")[-1].startswith("merged-"):
            return publish(root, staged)
        if point == "before":
            stop()
        publish(root, staged)
        if point == "after":
            stop()

    def delete(*args, **kwargs):
        result = remove(*args, **kwargs)
        if point == "between":
            stop()
        return result

    with monkeypatch.context() as patch:
        patch.setattr(writer, "publish", interrupt)
        patch.setattr(compaction, "remove", delete)
        assert main(CMD) == 0
        assert "InterruptedError" in capsys.readouterr().err
    assert reached == [point]
    assert partition.run(SEARCH, ALL) == expected
    assert main(CMD) == 0
    assert partition.run(SEARCH, ALL) == expected
    assert partition.schema(ALL) == schema
    assert len(list(ROOT.rglob("merged-*.parquet"))) == 1
    assert not list(ROOT.rglob("part-*.parquet"))
    assert physical() == original
    with duckdb.connect() as db:
        metadata = db.execute(
            "SELECT value FROM parquet_kv_metadata(?) WHERE key='hz'",
            [str(next(ROOT.rglob("merged-*.parquet")))],
        ).fetchone()[0]
    assert sorted(json.loads(metadata)["replaces"]) == names


def test_continuous_reader(partition, monkeypatch):
    expected = partition.run(SEARCH, ALL)
    assert len(expected.rows) == 3
    started, published, checked, done = (Event() for _ in range(4))
    publish = writer.publish

    def pause(root, staged):
        publish(root, staged)
        if any("merged-" in name for name in staged):
            published.set()
            if not checked.wait(10):
                raise TimeoutError

    def read():
        while not done.is_set():
            after = published.is_set()
            try:
                result = partition.run(SEARCH, ALL)
            except duckdb.IOException as exc:
                assert not after and ".parquet" in str(exc)
                continue
            assert result == expected
            started.set()
            if after:
                checked.set()

    monkeypatch.setattr(writer, "publish", pause)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(read)
        try:
            assert started.wait(10)
            status = main(CMD)
        finally:
            done.set()
            future.result(timeout=10)
    assert checked.is_set() and status == 0
    assert not list(ROOT.rglob("part-*.parquet"))
    assert partition.run(SEARCH, ALL) == expected


def test_retention(logs, monkeypatch, capsys):
    from hournull.intake import watch

    now = datetime.now(UTC).replace(hour=0, minute=0)
    monkeypatch.setattr(watch, "now", lambda: now)
    (logs / "input").write_text("".join(line(now - timedelta(days=i), str(i)) for i in range(3)))
    public = {"botsv1", "botsv1-winsec", "invictus-aws"}
    for dataset in [*public, "web"]:
        assert main(["ingest", "--dataset", dataset, "logs"]) == 0
    reader = DuckDBBackend(ROOT).open_readonly()
    assert main(CMD) == 0
    assert len(reader.run(SEARCH, ALL).rows) == 12
    Path("hournull.toml").write_text("[store]\nretention_days=1")
    with maintenance_lock(ROOT):
        assert main(CMD) == 0
        assert "skipped maintenance" in capsys.readouterr().err
        assert len(reader.run(SEARCH, ALL).rows) == 12
    assert main(CMD) == 0
    rows = reader.run(SEARCH, ALL).rows
    assert sorted((r["dataset"], r["event"]["message"]) for r in rows) == sorted(
        [(d, str(i)) for d in public for i in range(3)] + [("web", "0"), ("web", "1")]
    )


def test_staging_and_context(logs, monkeypatch):
    path = Path("context.yaml")
    for name in ("first", "second"):
        path.write_text(f"services: []\nchanges: []\nassets: [{{host: {name}}}]")
        assert main([*CMD, "--context", str(path)]) == 0
    assert len(list(ROOT.rglob("context-*.parquet"))) == 2
    stage = DuckDBBackend.stage
    old = (datetime.now(UTC) - timedelta(days=2)).timestamp()

    def interrupt(self, dataset, events):
        receipt = stage(self, dataset, events)
        live = self.root / receipt.staged[0]
        stale = live.with_name("part-orphan.parquet.tmp")
        recent = live.with_name("part-recent.parquet.tmp")
        stale.touch()
        recent.touch()
        os.utime(stale, (old, old))
        assert main(CMD) == 0
        assert live.exists() and recent.exists() and not stale.exists()
        return receipt

    monkeypatch.setattr(DuckDBBackend, "stage", interrupt)
    (logs / "file").write_text(line(datetime.now(UTC), "test"))
    assert main([*CMD, "logs"]) == 0
    assert len(list(ROOT.rglob("context-*.parquet"))) == 1
    assert len(DuckDBBackend(ROOT).open_readonly().run(SEARCH, ALL).rows) == 1


def test_cleanup_age(logs, monkeypatch):
    from hournull.intake import watch
    from hournull.intake.staging import clear_staging

    now = datetime.now(UTC).replace(microsecond=0)
    monkeypatch.setattr(watch, "now", lambda: now)
    cutoff = (now - timedelta(days=1)).timestamp()
    context = ROOT / "dataset=web-context/context-abandoned.parquet.tmp"
    context.parent.mkdir(parents=True)
    context.touch()
    os.utime(context, (cutoff - 1, cutoff - 1))
    for prefix in ("_generation", "_ingested"):
        for label, stamp in (("old", cutoff - 1), ("boundary", cutoff), ("fresh", cutoff + 1)):
            path = ROOT / f"{prefix}-{label}.tmp"
            path.touch()
            os.utime(path, (stamp, stamp))
    assert main(CMD) == 0
    assert not context.exists()
    assert sorted(p.name for p in ROOT.glob("*.tmp")) == [
        f"{prefix}-{label}.tmp"
        for prefix in ("_generation", "_ingested")
        for label in ("boundary", "fresh")
    ]
    paths = [
        ROOT / "dataset=web/class=base_event/date=day" / f"part-{name}.parquet.tmp"
        for name in ("first", "last")
    ]
    paths[0].parent.mkdir(parents=True)
    for path in paths:
        path.touch()
        os.utime(path, (cutoff - 1, cutoff - 1))
    clear_staging(ROOT, now, [{"staged": [str(path.relative_to(ROOT))]} for path in paths])
    assert not paths[0].exists() and paths[1].exists()


def test_merge_locks(partition, monkeypatch):
    from hournull.store.locks import Busy, exclusive

    original = compaction.merge
    observed = []

    def probe(*args):
        with pytest.raises(Busy), maintenance_lock(ROOT):
            pytest.fail("The maintenance lock is missing.")
        with exclusive(ROOT / "_ingested.lock"):
            observed.append(True)
        return original(*args)

    monkeypatch.setattr(compaction, "merge", probe)
    assert main(CMD) == 0
    assert observed == [True]


def test_streaming_merge(partition, monkeypatch):
    connect = compaction.connect

    def interactive():
        db = connect()
        db.execute("SET enable_progress_bar=true")
        return db

    monkeypatch.setattr(compaction, "connect", interactive)
    original = compaction.merge
    settings = []
    before = partition.run(SEARCH, ALL)

    def probe(db, root, files):
        settings.append(
            db.execute(
                "SELECT current_setting('temp_directory'), current_setting('enable_progress_bar')"
            ).fetchone()
        )
        original(db, root, files)

    monkeypatch.setattr(compaction, "merge", probe)
    assert main(CMD) == 0
    assert settings
    for directory, progress in settings:
        assert not progress
        assert directory and Path(directory).resolve().is_relative_to(ROOT.resolve())
    assert partition.run(SEARCH, ALL) == before


def test_failure_isolated(partition, logs, monkeypatch, capsys):
    today = datetime.now(UTC)
    days = [today - timedelta(days=i) for i in (2, 3)]
    with maintenance_lock(ROOT):
        for i in range(2):
            path = logs / f"other{i}"
            path.write_text(line(days[1], f"other{i}"))
            assert main([*CMD, str(path)]) == 0
    path = logs / "fresh"
    path.write_text(line(today, "fresh"))
    original = compaction.merge
    attempted = []

    def broken(db, root, files):
        attempted.append(files[0].path.parent.name)
        if len(attempted) == 1:
            raise duckdb.OutOfMemoryException("private log text\nsecond line")
        original(db, root, files)

    capsys.readouterr()
    with monkeypatch.context() as patch:
        patch.setattr(compaction, "merge", broken)
        assert main([*CMD, str(path)]) == 0
    report = capsys.readouterr().err.splitlines()
    assert len(report) == 1 and attempted[0].split("=")[1] in report[0]
    assert "OutOfMemoryException" in report[0] and "private" not in report[0]
    assert len(attempted) == 2 and len(list(ROOT.rglob("merged-*.parquet"))) == 1
    assert partition.run(SEARCH, ALL).total_matched == 6
    assert main(CMD) == 0
    assert len(list(ROOT.rglob("merged-*.parquet"))) == 2
    assert partition.run(SEARCH, ALL).total_matched == 6
