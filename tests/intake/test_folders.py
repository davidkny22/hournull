# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise listing errors while the rest of the import continues."""

import errno
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull.cli import main
from hournull.intake import watch

from .test_ingest import CMD, ONE, TWO, rows


@pytest.fixture
def blocked(logs, monkeypatch):
    errors = {}
    scan = os.scandir

    def listing(path):
        if not isinstance(path, int) and (error := errors.get(Path(path))):
            raise OSError(error, os.strerror(error), str(path))
        return scan(path)

    monkeypatch.setattr(os, "scandir", listing)
    return errors


@pytest.mark.parametrize("target", ["logs", "logs/closed"])
def test_listing(logs, blocked, target, capsys):
    (logs / "open").write_bytes(ONE)
    for name in ("closed", "other", "vanished"):
        folder = logs / name
        folder.mkdir()
        (folder / "hidden").write_bytes(TWO)
        blocked[Path("logs", name)] = errno.ENOENT if name == "vanished" else errno.EACCES
    assert main([*CMD, target]) == 1
    error = capsys.readouterr().err
    assert "closed" in error and "vanished" not in error
    if target == "logs":
        assert "other" in error
        assert [r["event"]["message"] for r in rows()] == ["Server.."]
    else:
        assert not rows()


def test_missing_watch_directory(logs, monkeypatch, capsys):
    def unexpected_poll(delay):
        pytest.fail("The watch started polling a missing directory.")

    monkeypatch.setattr(watch.time, "sleep", unexpected_poll)
    assert main([*CMD, "--watch", "missing"]) == 1
    assert capsys.readouterr().err.strip() == "--watch needs a directory."


@pytest.mark.parametrize("root", [True, False])
def test_watch_outage(logs, blocked, root, monkeypatch, capsys):
    folder = logs / "closed"
    folder.mkdir()
    (folder / "old").write_bytes(ONE)
    target = Path("logs") if root else Path("logs/closed")
    polls = []

    def advance(delay):
        polls.append(capsys.readouterr())
        if len(polls) in (2, 7):
            blocked[target] = errno.ENOENT if root else errno.EACCES
        if len(polls) == 2:
            (logs / "open").write_bytes(TWO)
        if len(polls) == 5:
            blocked.clear()
        if len(polls) >= 9:
            raise KeyboardInterrupt

    clock = SimpleNamespace(monotonic=lambda: len(polls), sleep=advance)
    monkeypatch.setattr(watch, "time", clock)
    assert main([*CMD, "--watch", "logs", "--watch-settle", "1"]) == 0
    assert [i for i, p in enumerate(polls) if ascii(str(target)) in p.err] == [2, 7]
    assert [i for i, p in enumerate(polls) if "written 1" in p.out] == [1, 6 if root else 3]
    assert not any("already read" in p.out for p in polls)


@pytest.mark.parametrize("watching", [False, True])
def test_interrupted_listing(logs, watching, monkeypatch, capsys):
    folder = logs / "a"
    folder.mkdir()
    (folder / "one").write_bytes(ONE)
    (logs / "b").mkdir()
    (logs / "b/two").write_bytes(TWO)
    target = Path("logs") if watching else Path("logs/a")
    polls = []
    scan = os.scandir

    class Interrupted:
        def __init__(self, entries):
            self.entries = entries

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.entries.close()

        def __iter__(self):
            return self

        def __next__(self):
            raise OSError(errno.EIO, os.strerror(errno.EIO), None if watching else str(target))

    def listing(path="."):
        entries = scan(path)
        interrupted = not watching or len(polls) in (1, 2)
        if interrupted and not isinstance(path, int) and Path(path) == target:
            return Interrupted(entries)
        return entries

    monkeypatch.setattr(os, "scandir", listing)
    if not watching:
        assert main([*CMD, "logs"]) == 1
        assert ascii(str(target)) in capsys.readouterr().err
        assert [r["event"]["message"] for r in rows()] == ["Next."]
        return

    def advance(delay):
        polls.append(capsys.readouterr())
        if len(polls) == 5:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    assert main([*CMD, "--watch", "logs", "--watch-settle", "1"]) == 0
    assert [i for i, p in enumerate(polls) if ascii(str(target)) in p.err] == [1]
    assert len(rows()) == 2
    assert "written 1" in polls[3].out
