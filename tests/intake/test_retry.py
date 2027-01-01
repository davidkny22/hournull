# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise disappearing parts, input changes and retry decisions."""

import errno
import gzip
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull import shared_files
from hournull.cli import main
from hournull.intake import batch, watch
from hournull.intake.journal import maintenance_lock
from hournull.store import writer

from .test_commits import FIRST, SECOND, messages
from .test_durability import CMD, LOG, ROOT

LATER = FIRST.replace(b"first", b"later")


def test_long_path_is_not_missing(tmp_path, monkeypatch):
    stat, scandir = Path.stat, os.scandir

    def refuse(original, path, **kwargs):
        if len(os.path.abspath(path)) < 256:
            return original(path, **kwargs)
        # Windows answers this way for a missing folder, and for a path that is too long.
        error = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
        error.winerror = 3
        raise error

    monkeypatch.setattr(Path, "stat", lambda path, **kwargs: refuse(stat, path, **kwargs))
    monkeypatch.setattr(os, "scandir", lambda path: refuse(scandir, path))
    path = tmp_path / ("a" * 256) / "b"
    with pytest.raises(FileNotFoundError):
        shared_files.exists(path)
    with pytest.raises(FileNotFoundError):
        list(shared_files.find(path, "*"))
    path = tmp_path / "a"
    assert not shared_files.exists(path) and not list(shared_files.find(path, "*"))


def test_missing_folder_with_long_path(tmp_path):
    folder = tmp_path.joinpath(*["a" * 60] * 5)
    try:
        folder.mkdir(parents=True)
    except OSError:
        pytest.skip("Windows has no support for long paths here.")
    for path in (folder / "b", folder / "b" / "c"):
        assert not shared_files.exists(path) and not list(shared_files.find(path, "*"))


def test_file_in_place_of_a_folder(tmp_path):
    (tmp_path / "file").touch()
    assert not shared_files.exists(tmp_path / "file" / "name")
    assert not list(shared_files.find(tmp_path / "file", "*"))


@pytest.mark.parametrize("cleanup", [False, True])
def test_missing_stage(logs, monkeypatch, capsys, cleanup):
    (logs / "a").write_bytes(FIRST + SECOND)
    (logs / "b").write_bytes(FIRST + SECOND)
    (logs / "c").write_bytes(FIRST + SECOND + SECOND)
    removed = []

    def move(path):
        removed.append(path)
        if cleanup:
            old = (datetime.now(UTC) - timedelta(days=2)).timestamp()
            path.chmod(stat.S_IWRITE)
            os.utime(path, (old, old))
            path.chmod(stat.S_IREAD)
            assert main(["ingest", "--dataset", "other"]) == 0
        else:
            path.rename(logs.parent / "quarantine")
        assert not path.exists()

    # Wait until both staged files are closed so removal cannot interrupt staging.
    original = Path.open

    def opening(path, *args, **kwargs):
        if path.name == "_ingested.lock" and not removed:
            parts = sorted(ROOT.rglob("part-*.parquet.tmp"))
            if len(parts) == 2:
                move(parts[-1])
        return original(path, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", opening)
        assert main(CMD) == 1
    out = capsys.readouterr().out
    assert removed and "already read" not in out and "has grown" not in out
    assert out.count("commit failed") == 3
    assert not LOG.exists() and not list(ROOT.rglob("*.parquet*"))
    assert main(CMD) == 0
    assert messages() == [("first",), ("second",)]


def test_missing_merge(logs, monkeypatch, capsys):
    with maintenance_lock(ROOT):
        for name in ("one", "two"):
            (logs / name).write_bytes(FIRST.replace(b"first", name.encode()))
            assert main(CMD) == 0
    original = writer.exists

    def move(path):
        if path.name.startswith("merged-") and path.suffix == ".tmp" and original(path):
            path.rename(logs.parent / "quarantine")
        return original(path)

    with monkeypatch.context() as patch:
        patch.setattr(writer, "exists", move)
        assert main(CMD) == 0
    assert "compaction" in capsys.readouterr().err
    assert messages() == [("one",), ("two",)]
    assert main(CMD) == 0
    assert len(list(ROOT.rglob("merged-*.parquet"))) == 1


@pytest.mark.parametrize("change", ["time", "size", "gone"])
def test_input_metadata(logs, monkeypatch, change):
    path = logs / "a"
    path.write_bytes(FIRST)
    before = path.stat()
    original = Path.stat
    opened = Path.open
    reads = 0

    def track(item, *args, **kwargs):
        nonlocal reads
        if item.name == "a":
            reads += 1
        return opened(item, *args, **kwargs)

    def alter(item, *args, **kwargs):
        nonlocal reads
        if item.name == "a" and reads == 2:
            reads += 1
            if change == "time":
                os.utime(path, (before.st_atime, before.st_mtime - 10))
            elif change == "size":
                path.write_bytes(FIRST + SECOND)
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
            else:
                path.unlink()
        return original(item, *args, **kwargs)

    monkeypatch.setattr(Path, "open", track)
    monkeypatch.setattr(Path, "stat", alter)
    assert main(CMD) == 1
    assert reads >= 3 and not LOG.exists() and not list(ROOT.rglob("*.parquet*"))


@pytest.mark.parametrize("concurrent", [False, True])
def test_known_file_is_not_reported_as_grown(logs, monkeypatch, capsys, concurrent):
    (logs / "long").write_bytes(FIRST + SECOND)
    (logs / "short").write_bytes(FIRST)
    original = Path.open

    def race(path, *args, **kwargs):
        if path.name == "_ingested.lock" and list(ROOT.rglob("*.parquet.tmp")):
            monkeypatch.setattr(Path, "open", original)
            assert main(CMD) == 0
        return original(path, *args, **kwargs)

    if concurrent:
        monkeypatch.setattr(Path, "open", race)
    else:
        assert main(CMD) == 0
    assert main([*CMD[:-1], "logs/long"]) == 0
    out = capsys.readouterr().out
    assert "already read" in out and "has grown" not in out


@pytest.mark.parametrize("limit", [1, 50_000])
def test_faster_import(logs, monkeypatch, capsys, limit):
    monkeypatch.setattr(batch, "LIMIT", limit)
    for name in "abcde":
        (logs / name).write_bytes(FIRST.replace(b"first", name.encode()))
    for name in "ac":
        (logs / f"{name}.copy").write_bytes((logs / name).read_bytes())
    original = Path.open
    others = ["b", "a"]

    def race(path, *args, **kwargs):
        # Another import saves a file each time this one is about to save its own.
        if others and path.name == "_ingested.lock" and list(ROOT.rglob("*.parquet.tmp")):
            name = others.pop()
            with monkeypatch.context() as patch:
                patch.setattr(Path, "open", original)
                assert main([*CMD[:-1], f"logs/{name}"]) == 0
            capsys.readouterr()
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", race)
    assert main(CMD) == 0
    out = capsys.readouterr().out
    assert not others and messages() == [(name,) for name in "abcde"]
    assert out.count("written 1, rejected 0") == 2 * 3 and out.count("already read") == 4
    # The first of two equal files is stored, also when they are read again.
    assert "c.copy' Records read 0" in out
    assert "commit failed" not in out and not list(ROOT.rglob("*.tmp"))


def meanwhile(monkeypatch, capsys, name, change):
    """Before the next import saves its commit, change some files and import one in another run."""
    original = Path.open

    def race(path, *args, **kwargs):
        if path.name == "_ingested.lock" and list(ROOT.rglob("*.parquet.tmp")):
            monkeypatch.setattr(Path, "open", original)
            assert main([*CMD[:-1], f"logs/{name}"]) == 0
            change()
            capsys.readouterr()
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", race)


# The last two hold, or begin with, a file that the other import saves.
@pytest.mark.parametrize("content", [b"", LATER, SECOND, SECOND + LATER])
def test_file_that_changes_before_it_is_read_again(logs, monkeypatch, capsys, content):
    (logs / "a").write_bytes(FIRST)
    (logs / "b").write_bytes(SECOND)
    (logs / "copy").write_bytes(FIRST)
    meanwhile(monkeypatch, capsys, "b", lambda: (logs / "a").write_bytes(content))
    # Nobody can store what the file held at first, so the import may not pass for a success.
    assert main(CMD) == 1
    assert capsys.readouterr().out.count("The file changed") == 1
    # The copy still holds the first content.
    assert messages() == [("first",), ("second",)]
    assert main(CMD) == 0
    assert messages() == [("first",), *([("later",)] if content == LATER else []), ("second",)]


def test_file_that_changes_beside_a_shorter_one(logs, monkeypatch, capsys):
    # The start of b has to be compared with a, and b no longer holds what was read.
    (logs / "a").write_bytes(FIRST)
    (logs / "b").write_bytes(SECOND)
    change = SECOND.replace(b"second", b"fourth")
    meanwhile(monkeypatch, capsys, "a", lambda: (logs / "b").write_bytes(change))
    assert main([*CMD[:-1], "logs/b"]) == 1
    assert capsys.readouterr().out.count("The file changed") == 1
    assert messages() == [("first",)]


def test_untouched_file_that_begins_with_a_changed_one(logs, monkeypatch, capsys):
    (logs / "a").write_bytes(FIRST)
    (logs / "b").write_bytes(FIRST + SECOND)
    (logs / "c").write_bytes(LATER)
    meanwhile(monkeypatch, capsys, "c", lambda: (logs / "a").write_bytes(b""))
    assert main(CMD) == 1
    assert capsys.readouterr().out.count("The file changed") == 1
    assert messages() == [("first",), ("later",), ("second",)]


def damage(path):
    """Give a gzip file a block type that does not exist."""
    content = path.read_bytes()
    path.write_bytes(content[:10] + b"\x07" + content[11:])


@pytest.mark.parametrize("spoil", [Path.unlink, damage])
def test_unreadable_file_that_begins_with_a_new_one(logs, monkeypatch, capsys, spoil):
    # If nobody noticed that the other import stored its start, its first event would count twice.
    (logs / "long.gz").write_bytes(gzip.compress(FIRST + SECOND))
    (logs / "other").write_bytes(LATER)
    (logs / "short").write_bytes(FIRST)
    meanwhile(monkeypatch, capsys, "short", lambda: spoil(logs / "long.gz"))
    assert main([*CMD[:-1], "logs/long.gz", "logs/other"]) == 1
    out = capsys.readouterr().out
    assert "commit failed" not in out and out.count("could not be read") == 1
    assert messages() == [("first",), ("later",)]


@pytest.mark.parametrize("gone", ["long", "short"])
def test_deleted_file_does_not_fail_the_others(logs, monkeypatch, capsys, gone):
    (logs / "long").write_bytes(SECOND + FIRST)
    (logs / "other").write_bytes(LATER)
    (logs / "short").write_bytes(FIRST.replace(b"first", b"b"))
    meanwhile(monkeypatch, capsys, "short", lambda: (logs / gone).unlink())
    assert main(CMD) == 1
    out = capsys.readouterr().out
    assert "commit failed" not in out and out.count("could not be read") == 1
    stored = [("b",), ("later",)]
    assert messages() == (
        stored if gone == "long" else [("b",), ("first",), ("later",), ("second",)]
    )


@pytest.mark.parametrize("failure", ["open", "lock", "recovery", "later", "append"])
def test_watch_retry(logs, monkeypatch, capsys, failure):
    (logs / "a").write_bytes(FIRST)
    (logs / "b").write_bytes(SECOND if failure != "append" else FIRST)
    if failure == "recovery":
        (logs.parent / "seed").write_bytes(FIRST.replace(b"first", b"seed"))
        assert main([*CMD[:-1], "seed"]) == 0
    if failure == "later":
        monkeypatch.setattr(batch, "LIMIT", 1)
    capsys.readouterr()
    original = Path.open
    tick = 0
    reports = []

    def fail(path, mode="r", **kwargs):
        if tick == 1:
            if failure == "open" and path.name == "a":
                raise OSError
            if path.name == "_ingested.lock" and (
                failure == "lock" or (failure == "later" and LOG.exists())
            ):
                raise PermissionError
            if path.name == LOG.name and (
                (failure == "recovery" and mode == "r+b") or (failure == "append" and mode == "a+b")
            ):
                raise OSError
        return original(path, mode, **kwargs)

    def sleep(delay):
        nonlocal tick
        reports.append(capsys.readouterr().out)
        tick += 1
        if tick == 4:
            raise KeyboardInterrupt

    monkeypatch.setattr(Path, "open", fail)
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: tick, sleep=sleep))
    assert main([*CMD[:-1], "--watch", "logs", "--watch-interval", "1", "--watch-settle", "1"]) == 0
    assert (
        reports[1].count("Records read 0")
        == {"open": 1, "lock": 2, "recovery": 2, "later": 1, "append": 1}[failure]
    )
    assert "already read" not in reports[1] and not reports[3]
    assert "written 1," in reports[2]
    expected = [("first",)]
    if failure != "append":
        expected.append(("second",))
    if failure == "recovery":
        expected.append(("seed",))
    assert messages() == sorted(expected)
