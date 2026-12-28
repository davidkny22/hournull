# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check storage use, shared partitions and operator diagnostics."""

import errno
import gzip
import json
import sys
import tempfile
from pathlib import Path

import duckdb
import pytest

from hournull.cli import main
from hournull.store import DuckDBBackend

CMD = ["ingest", "--dataset", "web", "logs"]
LINE = b'{"at":"2020-01-01T00:00:00Z","msg":"one"}\n'
ROOT = Path("hournull-data")


def test_retry_shared_stage(logs, monkeypatch, capsys):
    from hournull.intake import batch

    monkeypatch.setattr(batch, "LIMIT", 3)
    pack = Path("packs/local.yaml").read_text()
    Path("packs/first.yaml").write_text(
        pack.replace("pack: local", "pack: extra").replace(
            "json_has_field: at", "json_has_field: extra"
        )
    )
    (logs / "a").write_bytes(LINE + LINE.replace(b'"one"', b'"two","extra":true'))
    (logs / "b").write_bytes(LINE.replace(b"one", b"three"))
    stage = DuckDBBackend.stage
    calls = 0

    def fail(self, dataset, events):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError
        return stage(self, dataset, events)

    monkeypatch.setattr(DuckDBBackend, "stage", fail)
    assert main(CMD) == 1
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").project(
        "host"
    ).order("host").fetchall() == [("one",), ("two",)]
    output = capsys.readouterr().out
    assert output.count("Bytes written") == 2
    for part in ROOT.rglob("*.parquet"):
        host = duckdb.read_parquet(str(part)).project("host").fetchall()[0][0]
        name = {"one": "local", "two": "extra"}[host]
        assert f"Pack '{name}'. Bytes written {part.stat().st_size}." in output


def test_no_copy(logs, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(logs.parent))
    source = logs / "large.gz"
    source.write_bytes(gzip.compress(LINE.replace(b"one", b"x" * 10_000_000)))

    def sizes():
        return {
            p: p.stat().st_size for p in Path().rglob("*") if ROOT not in p.parents and p.is_file()
        }

    before = sizes()
    read = gzip.GzipFile.read
    samples = []

    def sample(*args):
        samples.append(sizes())
        return read(*args)

    monkeypatch.setattr(gzip.GzipFile, "read", sample)
    assert main(CMD) == 0
    assert samples and all(s == before for s in samples)
    assert sizes() == before


@pytest.mark.slow
def test_small_inputs(logs, capsys):
    for i in range(2000):
        (logs / str(i)).write_bytes(LINE.replace(b"one", str(i).encode()) * 5)
    assert main(CMD) == 0
    output = capsys.readouterr().out
    assert output.count("Events produced 5, written 5, rejected 0.") == 4000
    assert len(list(ROOT.rglob("*.parquet"))) == 1
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").count(
        "*"
    ).fetchall() == [(10000,)]


def test_run_bytes(logs, capsys):
    (logs / "a").write_bytes(LINE)
    (logs / "b").write_bytes(LINE.replace(b"one", b"two"))
    assert main(CMD) == 0
    size = sum(p.stat().st_size for p in ROOT.rglob("*.parquet"))
    output = capsys.readouterr().out
    assert output.count("Bytes written") == 1
    assert f"Pack 'local'. Bytes written {size}." in output


def test_context_problems(logs, capsys):
    path = Path("context.yaml")
    path.write_text("""services:
  - owner: 17
    unknown: private
  - hosts: server
assets:
  - team: team
changes:
  - time: bad
    author: [name]
""")
    assert main([*CMD[:-1], "--context", str(path)]) == 1
    output = capsys.readouterr().err
    for location in (
        "services[1].owner",
        "services[1].unknown",
        "services[2].hosts",
        "assets[1].team",
        "changes[1].time",
        "changes[1].author",
    ):
        assert location in output
    assert "private" not in output
    assert not list(ROOT.rglob("*.parquet"))


@pytest.mark.skipif(sys.platform != "win32", reason="The Windows lock uses the C runtime.")
def test_wait(logs, monkeypatch, capsys):
    import msvcrt

    original = msvcrt.locking
    attempts = 0

    def busy(fd, mode, length):
        nonlocal attempts
        if mode != msvcrt.LK_UNLCK and attempts < 12:
            attempts += 1
            raise PermissionError(errno.EACCES, "busy")
        return original(fd, mode, length)

    monkeypatch.setattr(msvcrt, "locking", busy)
    assert main(CMD) == 0
    assert attempts == 12
    assert capsys.readouterr().err.count("waiting") == 1


def test_changed_after_flush(logs, monkeypatch, capsys):
    from hournull.intake import batch

    monkeypatch.setattr(batch, "LIMIT", 3)
    (logs / "a").write_bytes(LINE)
    path = logs / "b"
    path.write_bytes(LINE.replace(b"one", b"two") * 3)
    read = batch.Importer.read

    def change(self, *args, **kwargs):
        if not getattr(self, "visited", False):
            self.visited = True
        else:
            path.write_bytes(LINE.replace(b"one", b"new") * 3)
        return read(self, *args, **kwargs)

    monkeypatch.setattr(batch.Importer, "read", change)
    assert main(CMD) == 1
    assert "changed" in capsys.readouterr().out
    record = json.loads((ROOT / "_ingested.jsonl").read_bytes())
    assert len(record["files"]) == 1
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").project(
        "host"
    ).fetchall() == [("one",)]
    assert not list(ROOT.rglob("*.tmp"))


def test_new_length_needs_full_hash(logs, monkeypatch):
    from hashlib import sha256

    from hournull.intake import journal

    path = logs / "a"
    path.write_bytes(LINE * 2)
    stage = DuckDBBackend.stage

    def change(self, dataset, events):
        result = stage(self, dataset, events)
        path.write_bytes(LINE + LINE.replace(b"one", b"new"))
        with journal.journal_lock(self.root, self):
            journal.append(
                self.root,
                {
                    "dataset": dataset,
                    "files": [{"sha256": sha256(b"x").hexdigest(), "length": 1}],
                    "staged": [],
                },
            )
        return result

    monkeypatch.setattr(DuckDBBackend, "stage", change)
    assert main(CMD) == 1
    assert not list(ROOT.rglob("*.parquet"))
