# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Drive the ingest command with a controlled polling clock."""

import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull.cli import main
from hournull.config.schema import Scope
from hournull.intake import watch
from hournull.store import DuckDBBackend
from hournull.store.contract import TypedQuery

CMD = ["ingest", "--dataset", "web", "--watch", "logs"]


@pytest.mark.parametrize(("interval", "settle"), [(10, 60), (2, 4)])
def test_watch(logs, monkeypatch, capsys, interval, settle):
    elapsed = 0
    start = datetime.now(UTC).replace(hour=23, minute=59, second=59, microsecond=0)
    start -= timedelta(seconds=interval + 2 * settle)
    path = logs / "a"
    data = f'{{"at":"{start.isoformat()}","msg":"one"}}\n'.encode()
    path.write_bytes(data)
    (logs / "empty").write_bytes(b"{}\n")
    reader = DuckDBBackend(Path("hournull-data")).open_readonly()

    def poll(delay):
        nonlocal elapsed
        assert delay == interval
        result = reader.run(TypedQuery("search_events"), Scope(("web",), ("*",)))
        if elapsed < interval + settle:
            assert not result.rows
        else:
            assert len(result.rows) == (2 if elapsed < 2 * interval + 2 * settle else 3)
        if elapsed == 0:
            path.write_bytes(data * 2)
        if elapsed == interval + settle:
            path.rename(logs / "renamed")
            (logs / "gzip").write_bytes(gzip.compress(data * 2))
            (logs / "grown").write_bytes(data * 3)
            (logs / "other").write_bytes(data.replace(b"one", b"two"))
            (logs / "copy").write_bytes(b"{}\n")
        if elapsed >= interval * 4 + 3 * settle:
            raise KeyboardInterrupt
        elapsed += delay

    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: elapsed, sleep=poll))
    monkeypatch.setattr(watch, "now", lambda: start + timedelta(seconds=elapsed))
    opts = (
        [] if interval == 10 else ["--watch-interval", str(interval), "--watch-settle", str(settle)]
    )
    assert main([*CMD, *opts]) == 0
    output = capsys.readouterr().out
    assert output.count("already read") == 3
    assert output.count("has grown") == 1 and "grown" in output
    assert output.count("unmatched 1") == 1
    assert output.count("Bytes written") == 2
    assert len(list(Path("hournull-data").rglob("merged-*.parquet"))) == 1


@pytest.mark.parametrize("flag", ["--watch-interval", "--watch-settle"])
def test_positive_interval(logs, flag):
    with pytest.raises(SystemExit) as exc:
        main([*CMD, flag, "0"])
    assert exc.value.code == 2


@pytest.mark.parametrize("fault", ["journal", "collision", "stage"])
def test_retry_commit(logs, monkeypatch, capsys, fault):
    from hournull.intake import journal
    from hournull.intake.batch import Importer

    now = datetime.now(UTC).isoformat()
    for name in ("a", "b"):
        (logs / name).write_text(f'{{"at":"{now}","msg":"{name}"}}\n')
    (logs / "broken").write_bytes(gzip.compress(b"{}")[:-4])
    attempts = []
    read = Importer.read

    def record(self, report, *args):
        attempts.append(report.path.name)
        return read(self, report, *args)

    monkeypatch.setattr(Importer, "read", record)
    if fault == "stage":
        from hournull.intake import batch

        monkeypatch.setattr(batch, "LIMIT", 1)
        stage = DuckDBBackend.stage

        def full(*args):
            monkeypatch.setattr(DuckDBBackend, "stage", stage)
            raise OSError

        monkeypatch.setattr(DuckDBBackend, "stage", full)
    elif fault == "collision":
        stage = DuckDBBackend.stage

        def race(self, *args):
            monkeypatch.setattr(DuckDBBackend, "stage", stage)
            assert main(["ingest", "--dataset", "web", "logs/a"]) == 0
            return stage(self, *args)

        monkeypatch.setattr(DuckDBBackend, "stage", race)
    else:
        write = journal._write

        def fail(*args):
            monkeypatch.setattr(journal, "_write", write)
            raise OSError

        monkeypatch.setattr(journal, "_write", fail)
    elapsed = 0
    counts = []
    reader = DuckDBBackend(Path("hournull-data")).open_readonly()

    def advance(delay):
        nonlocal elapsed
        counts.append(
            reader.run(TypedQuery("search_events"), Scope(("web",), ("*",))).total_matched
        )
        if elapsed == 3:
            raise KeyboardInterrupt
        elapsed += delay

    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: elapsed, sleep=advance))
    assert main([*CMD, "--watch-settle", "1", "--watch-interval", "1"]) == 0
    assert counts == [0, {"journal": 0, "stage": 1, "collision": 2}[fault], 2, 2]
    assert attempts.count("b") == (1 if fault == "stage" else 2) and attempts.count("a") == 2
    assert capsys.readouterr().out.count("broken") == 1


@pytest.mark.parametrize("watching", [False, True])
def test_maintenance_error_does_not_stop_import(logs, monkeypatch, capsys, watching):
    from hournull.intake import maintenance, watch

    CMD = ["ingest", "--dataset", "web"]
    start = datetime.now(UTC).replace(hour=12)
    (logs / "fresh").write_text(f'{{"at":"{start.isoformat()}","msg":"fresh"}}\n')
    elapsed = 0

    def advance(delay):
        nonlocal elapsed
        if elapsed >= 3:
            raise KeyboardInterrupt
        elapsed += delay

    def fail(*args):
        raise PermissionError("private")

    monkeypatch.setattr(maintenance, "clear_staging", fail)
    monkeypatch.setattr(watch, "now", lambda: start + timedelta(days=int(elapsed >= 1)))
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: elapsed, sleep=advance))
    args = (
        ["--watch", "logs", "--watch-interval", "1", "--watch-settle", "2"]
        if watching
        else ["logs"]
    )
    assert main([*CMD, *args]) == 0
    messages = capsys.readouterr().err.splitlines()
    assert len(messages) == 1 + int(watching)
    for index, message in enumerate(messages):
        assert str(start.date() + timedelta(days=index)) in message
        assert "PermissionError" in message and "private" not in message
    assert (
        DuckDBBackend(Path("hournull-data"))
        .open_readonly()
        .run(TypedQuery("search_events"), Scope(("web",), ("*",)))
        .total_matched
        == 1
    )
