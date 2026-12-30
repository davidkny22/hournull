# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Drive publication and recovery through the command with faults on disk."""

import errno
import io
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
from hournull.store import writer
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


@pytest.mark.parametrize("ending", [".parquet.tmp", ".parquet"])
def test_unanswered_publication(logs, unanswered, monkeypatch, capsys, ending):
    (logs / "a").write_bytes(FIRST)
    publish = writer.publish

    def silent(*args):
        monkeypatch.setattr(writer, "publish", publish)
        with unanswered(ending):
            publish(*args)

    monkeypatch.setattr(writer, "publish", silent)
    assert main(CMD) == 1
    assert "Publication is incomplete" in capsys.readouterr().out
    assert main(CMD) == 0
    assert messages() == [("first",)]


def test_unanswered_rollback(logs, unanswered, monkeypatch):
    (logs / "a").write_bytes(FIRST)
    assert main(CMD) == 0
    before = LOG.read_bytes()
    append = journal.append

    def silent(*args):
        with unanswered(LOG.name):
            append(*args)

    def fail(stream, data):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(journal, "append", silent)
    monkeypatch.setattr(journal, "_write", fail)
    (logs / "b").write_bytes(SECOND)
    assert main(CMD) == 1
    assert LOG.read_bytes() == before


def test_unanswered_drop(logs, unanswered, monkeypatch):
    (logs / "a").write_bytes(FIRST)
    assert main(CMD) == 0
    discard = writer._discard

    def silent(path):
        with unanswered(".parquet"):
            discard(path)

    with monkeypatch.context() as patch:
        patch.setattr(writer, "_discard", silent)
        assert main(["datasets", "drop", "web", "--yes"]) == 1
    assert LOG.read_bytes()
    assert main(["datasets", "drop", "web", "--yes"]) == 0
    assert not list(ROOT.rglob("*.parquet"))


@pytest.fixture
def unheard(unanswered, monkeypatch):
    """Return a function that hides the journal when a command reads it for the nth time."""
    recover = journal._recover

    def hide(turn, code=None):
        calls = []

        def silent(*args):
            calls.append(args)
            if len(calls) != turn:
                return recover(*args)
            with unanswered(LOG.name, code):
                return recover(*args)

        monkeypatch.setattr(journal, "_recover", silent)

    return hide


@pytest.mark.parametrize("code", [None, 53, 67])
def test_drop_with_unanswered_journal(logs, unheard, code):
    (logs / "a").write_bytes(FIRST)
    other = ["ingest", "--dataset", "other", "logs"]
    assert main(CMD) == main(other) == 0
    before = LOG.read_bytes()
    unheard(1, code)
    assert main(["datasets", "drop", "web", "--yes"]) == 1
    assert LOG.read_bytes() == before
    assert main(["datasets", "drop", "web", "--yes"]) == 0
    assert main(other) == 0
    assert messages() == [("first",)]


def test_cleanup_with_unanswered_journal(logs, unheard, monkeypatch, capsys):
    def fail(*args):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    (logs / "a").write_bytes(FIRST)
    with monkeypatch.context() as patch:
        patch.setattr(writer, "publish", fail)
        assert main(CMD) == 1
    (staged,) = ROOT.rglob("*.parquet.tmp")
    os.utime(staged, (0, 0))
    unheard(1)
    assert main(CMD) == 0
    assert "could not finish maintenance" in capsys.readouterr().err
    assert messages() == [("first",)]


@pytest.mark.parametrize("folder", ["dataset=web", "dataset=web-context"])
@pytest.mark.parametrize("code", [None, 53])
def test_unlisted_dataset(logs, unanswered, folder, code):
    (logs / "a").write_bytes(FIRST)
    Path("context").write_text("services: []\nchanges: []\nassets: []")
    assert main([*CMD, "--context", "context"]) == 0
    before = LOG.read_bytes()
    with unanswered(folder, code, listing=True):
        assert main(["datasets", "drop", "web", "--yes"]) == 1
    assert LOG.read_bytes() == before
    assert main(["datasets", "drop", "web", "--yes"]) == 0
    assert not list(ROOT.rglob("*.parquet"))


def test_unlisted_context(logs, unanswered):
    (logs / "a").write_bytes(FIRST)
    Path("context").write_text("services: []\nchanges: []\nassets: []")
    command = [*CMD, "--context", "context"]
    assert main(command) == 0
    before = list(ROOT.rglob("context-*"))
    with unanswered("dataset=web-context", listing=True):
        assert main(command) == 1
    assert list(ROOT.rglob("context-*")) == before != []


def test_retention_with_unlisted_datasets(logs, unanswered, capsys):
    folder = logs.parent / "datasets"
    folder.mkdir()
    (folder / "ours.yaml").write_text(
        "license: CC0\ncollected: 2020\nprofiles: {default: [web]}\nfiles:\n"
        f"  - {{url: 'https://example.net/a', sha256: {'ab' * 32}, bytes: 1, profile: default,"
        " dataset: web}\n"
    )
    Path("hournull.toml").write_text("[store]\nretention_days=1")
    (logs / "a").write_bytes(FIRST)
    assert main(CMD) == 0
    with unanswered("datasets", listing=True):
        assert main(["ingest", "--dataset", "other", "logs"]) == 0
    error = capsys.readouterr().err
    assert "skipped maintenance" in error and ascii(str(folder))[1:-1] in error
    assert list(ROOT.glob("dataset=web/**/*.parquet"))


def test_lost_journal(logs, unanswered, monkeypatch, capsys):
    (logs / "a").write_bytes(FIRST)
    assert main(CMD) == 0
    (logs / "b").write_bytes(SECOND)
    write, recorded, opening = journal._write, journal._recorded, Path.open

    class Lost(io.FileIO):
        def truncate(self, *args):
            raise OSError(errno.ETIMEDOUT, os.strerror(errno.ETIMEDOUT))

    def lose(path, mode="r", *args, **kwargs):
        if path.name == LOG.name and mode == "a+b":
            return Lost(path, mode)
        # Windows calls the file of a server that it cannot reach missing.
        if path.name == LOG.name and mode == "rb":
            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
        return opening(path, mode, *args, **kwargs)

    def fail(*args):
        write(*args)
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    def ask(*args):
        with unanswered(LOG.name, 53):
            return recorded(*args)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", lose)
        patch.setattr(journal, "_write", fail)
        patch.setattr(journal, "_recorded", ask)
        assert main(CMD) == 1
    assert "The journal result is unknown" in capsys.readouterr().out
    assert main(CMD) == 0
    assert messages() == [("first",), ("second",)]


def test_failed_first_record(logs, monkeypatch, capsys):
    (logs / "a").write_bytes(FIRST)

    def fail(*args):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    with monkeypatch.context() as patch:
        patch.setattr(journal, "_write", fail)
        patch.setattr(journal, "_sync_directory", fail)
        assert main(CMD) == 1
    assert "No events from this commit were written" in capsys.readouterr().out
    assert main(CMD) == 0
    assert messages() == [("first",)]


@pytest.mark.parametrize("ending,listing", [("local.yaml", False), ("packs", True)])
def test_unanswered_packs(logs, unanswered, capsys, ending, listing):
    (logs / "a").write_bytes(FIRST)
    with unanswered(ending, listing=listing):
        assert main(CMD) == 1
    assert ascii(str(logs.parent / "packs"))[:-1] in capsys.readouterr().err
    assert main(CMD) == 0
    assert messages() == [("first",)]


def test_unanswered_settings(logs, unanswered, monkeypatch, capsys):
    (logs / "a").write_bytes(FIRST)
    Path("hournull.toml").write_text('[store]\npath = "team"')
    with unanswered("hournull.toml", 53):
        # Python does not name the code of Windows when it opens a file.
        monkeypatch.setattr(Path, "read_text", Mock(side_effect=FileNotFoundError))
        assert main(CMD) == 2
    assert "hournull.toml cannot be read" in capsys.readouterr().err
    assert not ROOT.exists()


def test_settings_that_link_to_themselves(logs, capsys):
    (logs / "a").write_bytes(FIRST)
    path = Path("hournull.toml")
    try:
        path.symlink_to(path)
    except OSError:
        pytest.skip("This account may not create links.")
    assert main(CMD) == 2
    assert "hournull.toml cannot be read" in capsys.readouterr().err
    assert not ROOT.exists()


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
