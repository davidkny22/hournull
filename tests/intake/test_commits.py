# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Interrupt real imports and inspect what the next command publishes."""

import os
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest

from hournull.cli import main
from hournull.intake import journal

COMMAND = [sys.executable, "-m", "hournull", "ingest", "--dataset", "web", "logs"]
FIRST = b'{"at":"2020-01-01T00:00:00Z","msg":"first"}\n'
SECOND = b'{"at":"2020-01-02T00:00:00Z","msg":"second"}\n'

INTERRUPT = """
import os
import sys
from pathlib import Path
from hournull.cli import main
from hournull.store import writer
from hournull.intake import journal
point = sys.argv.pop(1)
def stop(name):
    if name == point:
        os._exit(77)
stage = writer.stage
def staging(*args):
    stop("before stage")
    receipt = stage(*args)
    stop("after stage")
    return receipt
writer.stage = staging
write = journal._write
def writing(stream,data):
    if point == "partial":
        stream.write(data[:len(data)//2])
        os.fsync(stream.fileno())
        stop("partial")
    write(stream,data)
    stop("complete")
journal._write = writing
rename = Path.rename
def renaming(self,target):
    result = rename(self,target)
    if self.name.endswith(".parquet.tmp"):
        stop("between renames")
    return result
Path.rename = renaming
writer.bump_generation = lambda root: stop("generation")
sys.exit(main())
"""


def messages():
    """Return the messages of all published events in order."""
    return (
        duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet")
        .project("json_extract_string(event,'$.message') AS msg")
        .order("msg")
        .fetchall()
    )


@pytest.mark.parametrize(
    "point", ["before stage", "after stage", "partial", "complete", "between renames", "generation"]
)
def test_restart(logs, point):
    (logs / "a").write_bytes(FIRST + SECOND)
    result = subprocess.run([sys.executable, "-c", INTERRUPT, point, *COMMAND[3:]], timeout=30)  # noqa: S603
    assert result.returncode == 77
    if point in {"before stage", "after stage", "partial", "complete"}:
        assert not list(Path("hournull-data").rglob("*.parquet"))
    subprocess.run(COMMAND, check=True, timeout=30)  # noqa: S603
    assert messages() == [("first",), ("second",)]
    assert Path("hournull-data/_generation").is_file()
    assert len(Path("hournull-data/_ingested.jsonl").read_bytes().splitlines()) == 1


@pytest.mark.parametrize("complete", [False, True])
def test_rollback(logs, monkeypatch, complete):
    (logs / "a").write_bytes(FIRST)
    assert main(COMMAND[3:]) == 0
    path = Path("hournull-data/_ingested.jsonl")
    before = path.read_bytes()

    def fail(stream, data):
        stream.write(data if complete else data[:-1])
        os.fsync(stream.fileno())
        raise OSError

    monkeypatch.setattr(journal, "_write", fail)
    (logs / "b").write_bytes(SECOND)
    assert main(COMMAND[3:]) == 1
    assert path.read_bytes() == before
    assert not list(path.parent.rglob("*.tmp"))
    assert messages() == [("first",)]


def test_parallel(logs):
    (logs / "a").write_bytes(FIRST + SECOND)
    with subprocess.Popen(COMMAND) as one, subprocess.Popen(COMMAND) as two:  # noqa: S603
        codes = sorted([one.wait(timeout=30), two.wait(timeout=30)])
    assert codes == [0, 0]
    assert messages() == [("first",), ("second",)]
    assert len(Path("hournull-data/_ingested.jsonl").read_bytes().splitlines()) == 1


@pytest.mark.parametrize("suffix", [b"", SECOND])
def test_concurrent_commit_check(logs, monkeypatch, capsys, suffix):
    from hournull.store import DuckDBBackend

    (logs / "a").write_bytes(FIRST + suffix)
    stage = DuckDBBackend.stage

    def concurrent(self, dataset, events):
        receipt = stage(self, dataset, events)
        (logs / "a").write_bytes(FIRST)
        subprocess.run(COMMAND, timeout=30, check=True)  # noqa: S603
        (logs / "a").write_bytes(FIRST + suffix)
        return receipt

    monkeypatch.setattr(DuckDBBackend, "stage", concurrent)
    assert main(COMMAND[3:]) == 0
    assert ("has grown" if suffix else "already read") in capsys.readouterr().out
    assert messages() == [("first",)]
    assert not list(Path("hournull-data").rglob("*.tmp"))


def test_changed_input(logs, monkeypatch, capsys):
    from hournull.intake.batch import Importer

    path = logs / "a"
    path.write_bytes(FIRST)
    read = Importer.read

    def change(*args):
        path.write_bytes(SECOND)
        return read(*args)

    monkeypatch.setattr(Importer, "read", change)
    assert main(COMMAND[3:]) == 1
    assert "changed" in capsys.readouterr().out
    assert not Path("hournull-data/_ingested.jsonl").exists()
    assert not list(Path("hournull-data").rglob("*.parquet"))


@pytest.mark.parametrize("first,second", [("duckdb", "plain"), ("plain", "duckdb")])
def test_backend_switch(logs, first, second):
    from tests.conformance.command import install

    install(logs.parent)
    (logs / "a").write_bytes(FIRST)

    def invoke(name, path="hournull-data"):
        Path("hournull.toml").write_text(f'[store]\nbackend="{name}"\npath="{path}"')
        return subprocess.run(  # noqa: S603
            COMMAND, capture_output=True, text=True, timeout=30
        )

    assert invoke(first).returncode == 0
    journal = Path("hournull-data/_ingested.jsonl")
    before = journal.read_bytes()
    refused = invoke(second)
    assert refused.returncode != 0
    assert all(key in refused.stderr for key in (first, second, "store.path"))
    assert journal.read_bytes() == before
    separate = invoke(second, "other")
    assert separate.returncode == 0 and "written 1" in separate.stdout
