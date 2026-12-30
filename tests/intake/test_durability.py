# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Drive publication and recovery through the command with faults on disk."""

import errno
import json
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from hournull import durability
from hournull.cli import main
from hournull.intake import journal
from hournull.intake.journal import maintenance_lock
from hournull.store.locks import Busy, exclusive

from .test_commits import COMMAND, FIRST, SECOND, messages

ROOT = Path("hournull-data")
LOG = ROOT / "_ingested.jsonl"
CMD = COMMAND[3:]


def test_journal_sync(logs, monkeypatch):
    (logs / "a").write_bytes(FIRST)
    sync = durability.sync
    rename = Path.rename
    order = []

    def barrier(fd):
        sync(fd)
        if LOG.exists() and os.path.samestat(os.fstat(fd), LOG.stat()):
            assert LOG.read_bytes().endswith(b"\n")
            order.append("journal")

    def publish(path, target):
        if path.name.endswith(".parquet.tmp"):
            order.append("publish")
        return rename(path, target)

    monkeypatch.setattr(durability, "sync", barrier)
    monkeypatch.setattr(Path, "rename", publish)
    assert main(CMD) == 0
    assert order == ["journal", "publish"]


def test_drive_without_full_save(logs, monkeypatch):
    (logs / "a").write_bytes(FIRST)
    full = Mock(side_effect=OSError(errno.ENOTTY, "Refused."))
    with monkeypatch.context() as patch:
        patch.setattr(durability, "fcntl", SimpleNamespace(F_FULLFSYNC=object(), fcntl=full))
        assert main(CMD) == 1
    assert main(CMD) == 0
    assert messages() == [("first",)]


def test_repair_save(logs, monkeypatch, full_saves):
    LOG.parent.mkdir()
    LOG.write_bytes(b'{"unfinished"')
    (logs / "a").write_bytes(FIRST)
    assert main(CMD) == 0
    assert full_saves.hold(LOG, 0) and full_saves.hold(LOG)
    full_saves.clear()
    assert main(CMD) == 0
    assert full_saves.hold(LOG)
    size = LOG.stat().st_size

    def fail(stream, data):
        full_saves.clear()
        stream.write(data)
        monkeypatch.setattr(journal, "_write", save)
        raise OSError(errno.EIO, "Disk error.")

    save = journal._write
    (logs / "b").write_bytes(SECOND)
    monkeypatch.setattr(journal, "_write", fail)
    assert main(CMD) == 1
    assert full_saves.hold(LOG, size)
    assert main(CMD) == 0
    assert messages() == [("first",), ("second",)]


@pytest.mark.parametrize("point", ["rename", "generation"])
def test_pending(logs, monkeypatch, capsys, point):
    (logs / "a").write_bytes(FIRST + SECOND + b'{"at":"bad"}\n')
    method = "rename" if point == "rename" else "replace"
    original = getattr(Path, method)

    def fault(path, target):
        if target.name == "_generation" or path.name.endswith(".parquet.tmp"):
            raise OSError
        return original(path, target)

    with monkeypatch.context() as patch:
        patch.setattr(Path, method, fault)
        assert main(CMD) == 1
    out = capsys.readouterr().out
    assert out.count("Events produced 3, written 2, rejected 1.") == 2
    assert "Publication is incomplete" in out and "Bytes written" in out
    assert main(CMD) == 0
    assert messages() == [("first",), ("second",)]
    assert "already read" in capsys.readouterr().out


@pytest.mark.parametrize("outcome", ["complete", "partial", "unknown"])
def test_rollback_failure(logs, monkeypatch, capsys, outcome):
    (logs / "a").write_bytes(FIRST)
    original = Path.open

    class Broken:
        def __init__(self, stream):
            self.stream = stream

        def __getattr__(self, key):
            return getattr(self.stream, key)

        def write(self, data):
            self.stream.write(data[:-1] if outcome == "partial" else data)
            raise OSError

        def truncate(self, start):
            raise OSError

    def fault(path, mode="r", **kwargs):
        if path.name == LOG.name:
            if mode == "a+b":
                return Broken(original(path, mode, **kwargs))
            if mode == "rb" and outcome == "unknown":
                raise OSError
        return original(path, mode, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", fault)
        assert main(CMD) == 1
    out = capsys.readouterr().out
    expected = {
        "complete": "written 1, rejected 0",
        "partial": "written 0, rejected 1",
        "unknown": "written and rejected counts are unknown",
    }
    assert out.count(expected[outcome]) == 2
    assert len(list(ROOT.rglob("*.parquet.tmp"))) == 1
    assert main(CMD) == 0
    assert messages() == [("first",)]


def test_cleanup_recovers_before_removal(logs, monkeypatch):
    (logs / "a").write_bytes(FIRST)
    rename = Path.rename

    def deny(path, target):
        if path.name.endswith(".parquet.tmp"):
            raise OSError
        return rename(path, target)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "rename", deny)
        assert main(CMD) == 1
    path = ROOT / json.loads(LOG.read_bytes())["staged"][0]
    old = (datetime.now(UTC) - timedelta(days=2)).timestamp()
    path.chmod(stat.S_IWRITE)
    os.utime(path, (old, old))
    path.chmod(stat.S_IREAD)
    assert main(CMD) == 0
    assert messages() == [("first",)]


def test_drop_lock(logs):
    (logs / "a").write_bytes(FIRST)
    assert main(CMD) == 0
    with maintenance_lock(ROOT):
        assert main(["datasets", "drop", "web", "--yes"]) == 1
    assert messages() == [("first",)]


def test_context_lock(logs, monkeypatch):
    Path("context").write_text("services: []\nassets: []\nchanges: []")
    rename = Path.rename
    observed = []

    def probe(path, target):
        if path.name.startswith("context-"):
            with pytest.raises(Busy), exclusive(ROOT / "_ingested.lock"):
                pytest.fail("The journal lock is free.")
            observed.append(path)
        return rename(path, target)

    monkeypatch.setattr(Path, "rename", probe)
    assert main([*CMD, "--context", "context"]) == 0
    assert len(observed) == 1


def test_retention_keeps_the_journal(logs, capsys):
    instant = datetime.now(UTC) - timedelta(days=3)
    (logs / "a").write_text(json.dumps({"at": instant.isoformat()}))
    assert main(CMD) == 0
    before = LOG.read_bytes()
    assert list(ROOT.rglob("*.parquet"))
    Path("hournull.toml").write_text("[store]\nretention_days=1")
    assert main(CMD) == 0
    assert not list(ROOT.rglob("*.parquet*"))
    assert LOG.read_bytes() == before
    assert "already read" in capsys.readouterr().out
