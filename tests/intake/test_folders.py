# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise folders that cannot be listed or opened while the rest of the import continues."""

import errno
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull.cli import main
from hournull.intake import folders, streams, watch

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


def link_folder(path, target):
    """Make a link to a folder, or a junction on Windows, where links need a right of their own."""
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target.resolve()), str(path))
    else:
        path.symlink_to(target.resolve(), target_is_directory=True)


def test_linked_folder(logs, tmp_path, capsys):
    outside = tmp_path / "outside" / "deeper"
    outside.mkdir(parents=True)
    (outside / "log").write_bytes(ONE)
    inside = logs / "z-inside"
    inside.mkdir()
    (inside / "log").write_bytes(TWO)
    link_folder(logs / "a", outside.parent)
    link_folder(logs / "again", outside.parent)
    link_folder(logs / "b", inside)
    link_folder(outside / "loop", outside.parent)
    link_folder(inside / "up", logs)
    assert main([*CMD, "logs"]) == 0
    listed = [line for line in capsys.readouterr().out.splitlines() if line.startswith("'logs")]
    names = [str(Path("logs", *parts)) for parts in (("a", "deeper", "log"), ("z-inside", "log"))]
    assert [line.split("' ")[0] + "'" for line in listed] == [ascii(name) for name in names]
    assert [r["event"]["message"] for r in rows()] == ["Server..", "Next."]


def test_link_to_locked_folder(logs, tmp_path, blocked, capsys):
    (tmp_path / "outside").mkdir()
    link_folder(logs / "a", tmp_path / "outside")
    (logs / "log").write_bytes(ONE)
    blocked[Path("logs", "a")] = errno.EACCES
    assert main([*CMD, "logs"]) == 1
    assert ascii(str(Path("logs", "a"))) in capsys.readouterr().err
    assert len(rows()) == 1


@pytest.fixture
def locked(logs, monkeypatch):
    """Return a folder of two logs, and a function that lets files be listed but not opened."""
    folder = logs / "locked"
    folder.mkdir()
    (folder / "one").write_bytes(TWO)
    (folder / "two").write_bytes(TWO.replace(b"Next", b"Last"))
    state = [False]
    if os.name == "posix" and os.geteuid() != 0:
        yield folder, lambda closed: folder.chmod(0o444 if closed else 0o755)
        folder.chmod(0o755)
        return
    # Windows has no such folder, and root may open every file.
    for name in ("stat", "lstat", "open"):
        real = getattr(os, name)

        def refuse(path, *args, real=real, **kwargs):
            if state[0] and not isinstance(path, int) and Path(path).absolute().parent == folder:
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, name, refuse)
    yield folder, lambda closed: state.__setitem__(0, closed)


def test_locked_folder(logs, locked, capsys):
    _folder, lock = locked
    (logs / "open").write_bytes(ONE)
    lock(True)
    assert main([*CMD, "logs"]) == 1
    error = capsys.readouterr().err
    assert error.count(ascii(str(Path("logs/locked")))) == 1
    assert [r["event"]["message"] for r in rows()] == ["Server.."]
    lock(False)
    assert main([*CMD, "logs"]) == 0
    assert sorted(r["event"]["message"] for r in rows()) == ["Last.", "Next.", "Server.."]


def test_file_in_locked_folder(logs, locked, capsys):
    _, lock = locked
    (logs / "open").write_bytes(ONE)
    lock(True)
    assert main([*CMD, "logs/locked/one", "logs/open"]) == 1
    out = capsys.readouterr().out
    assert ascii(str(Path("logs/locked/one"))) in out and "written 1" in out
    assert [r["event"]["message"] for r in rows()] == ["Server.."]


def test_file_removed_after_listing(logs, monkeypatch, capsys):
    (logs / "open").write_bytes(ONE)
    (logs / "gone").write_bytes(TWO)
    scan = folders.scan

    def listing(directory):
        found = scan(directory)
        (logs / "gone").unlink()
        return found

    monkeypatch.setattr(folders, "scan", listing)
    assert main([*CMD, "logs"]) == 0
    captured = capsys.readouterr()
    assert not captured.err and "gone" not in captured.out
    assert len(rows()) == 1


def link(target, path):
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip("This account may not make links.")


DEVICE = pytest.param(
    "/dev/null", marks=pytest.mark.skipif(os.name == "nt", reason="Windows has no such file.")
)


@pytest.mark.parametrize("target", ["loop", "missing", "open/name", "a?b*", DEVICE])
@pytest.mark.parametrize("watching", [False, True])
def test_link_to_no_file(logs, target, watching, monkeypatch, capsys):
    (logs / "open").write_bytes(ONE)
    link(target, logs / "loop")
    polls = []

    def advance(delay):
        polls.append(delay)
        if len(polls) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    options = ["--watch", "logs", "--watch-settle", "1"] if watching else ["logs"]
    assert main([*CMD, *options]) == 0
    captured = capsys.readouterr()
    assert not captured.err and "loop" not in captured.out
    assert len(rows()) == 1


def test_link_into_locked_folder(logs, tmp_path, monkeypatch, capsys):
    (logs / "open").write_bytes(ONE)
    target = tmp_path / "other"
    target.write_bytes(TWO)
    link(target, logs / "link")
    for name in ("stat", "open"):
        real = getattr(os, name)

        def refuse(path, *args, real=real, **kwargs):
            if path in (Path("logs/link"), str(Path("logs/link"))) and kwargs.get(
                "follow_symlinks", True
            ):
                raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
            return real(path, *args, **kwargs)

        monkeypatch.setattr(os, name, refuse)
    assert main([*CMD, "logs"]) == 1
    captured = capsys.readouterr()
    assert not captured.err
    assert ascii(str(Path("logs/link"))) in captured.out
    assert [r["event"]["message"] for r in rows()] == ["Server.."]


@pytest.mark.skipif(os.name == "nt", reason="Windows counts this link as broken.")
def test_link_to_long_name(logs, capsys):
    (logs / "open").write_bytes(ONE)
    link("x" * 300, logs / "link")
    assert main([*CMD, "logs"]) == 1
    assert ascii(str(Path("logs/link"))) in capsys.readouterr().out
    assert len(rows()) == 1


# Windows refuses files from 260 UTF-16 units on and folders from 256 on, and an emoji takes two.
# Code 3 stands for a missing folder, 53 and 67 for a file server that cannot be reached.
@pytest.mark.parametrize(
    ("full", "code", "named"),
    [
        ("x" * 256, 3, True),
        ("\U0001f600" * 128, 3, True),
        ("x" * 240, 3, False),
        ("x" * 260, 2, False),
        ("x" * 240, 53, True),
        ("x" * 240, 67, True),
    ],
)
@pytest.mark.parametrize("watching", [False, True])
def test_wrongly_missing(logs, full, code, named, watching, monkeypatch, capsys):
    (logs / "open").write_bytes(ONE)
    (logs / "file").write_bytes(TWO)
    (logs / "folder").mkdir()
    file, folder = Path("logs/file"), Path("logs/folder")
    absolute, polls = os.path.abspath, []

    def lose(module, name, lost):
        original = getattr(module, name)

        def missing(path, *args, **kwargs):
            if not isinstance(path, int) and Path(path) == lost:
                error = FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), str(path))
                error.winerror = code
                raise error
            return original(path, *args, **kwargs)

        monkeypatch.setattr(module, name, missing)

    def advance(delay):
        polls.append(delay)
        if len(polls) == 3:
            raise KeyboardInterrupt

    lose(Path, "stat", file)
    lose(os, "scandir", folder)
    monkeypatch.setattr(os.path, "abspath", lambda p: full if p in (file, folder) else absolute(p))
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    options = ["--watch", "logs", "--watch-settle", "1"] if watching else ["logs"]
    assert main([*CMD, *options]) == int(named and not watching)
    captured = capsys.readouterr()
    messages = captured.err if watching else captured.out
    assert messages.count(ascii(str(file))) == named * max(1, len(polls))
    assert captured.err.count(ascii(str(folder))) == named
    assert len(rows()) == 1


@pytest.mark.parametrize("name_too", [False, True])
def test_unreadable_file(logs, monkeypatch, capsys, name_too):
    (logs / "open").write_bytes(ONE)
    (logs / "damaged").write_bytes(TWO)
    for method in ("stat", "lstat"):
        original = getattr(Path, method)

        def fail(path, original=original, link=method == "lstat", **kwargs):
            follow = not link and kwargs.get("follow_symlinks", True)
            if path.name == "damaged" and (name_too or follow):
                raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
            return original(path, **kwargs)

        monkeypatch.setattr(Path, method, fail)
    main([*CMD, "logs"])
    captured = capsys.readouterr()
    assert ascii(str(Path("logs/damaged"))) in captured.out and not captured.err


def test_watch_locked_folder(logs, locked, monkeypatch, capsys):
    _, lock = locked
    lock(True)
    polls = []

    def advance(delay):
        polls.append(capsys.readouterr())
        if len(polls) == 2:
            lock(False)
        if len(polls) == 5:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    assert main([*CMD, "--watch", "logs", "--watch-settle", "1"]) == 0
    for name in ("one", "two"):
        path = ascii(str(Path("logs/locked", name)))
        assert [i for i, p in enumerate(polls) if path in p.err] == [0, 1]
    assert len(rows()) == 2


def test_watch_many_locked_folders(logs, monkeypatch):
    # A file that fails for another reason must not use up the one wait of a poll.
    (logs / "damaged").write_bytes(TWO)
    scan = folders.scan
    monkeypatch.setattr(folders, "scan", lambda path: (sorted(scan(path)[0]), set()))
    for name in ("one", "two", "three"):
        (logs / name).mkdir()
        (logs / name / "log").write_bytes(ONE)
    refuse = PermissionError(errno.EACCES, os.strerror(errno.EACCES))
    stat, retry = Path.stat, watch.retry_permission
    polls, waits = [], []

    def closed(path, **kwargs):
        if path.name == "damaged":
            raise OSError(errno.EIO, os.strerror(errno.EIO))
        if path.name == "log":
            raise refuse
        return stat(path, **kwargs)

    def counted(operation):
        try:
            return retry(operation)
        except PermissionError:
            waits.append(len(polls))
            raise

    def advance(delay):
        polls.append(delay)
        if len(polls) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(Path, "stat", closed)
    monkeypatch.setattr(watch, "retry_permission", counted)
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    assert main([*CMD, "--watch", "logs"]) == 0
    assert waits == [0, 1]


@pytest.mark.parametrize("options", [[], ["--watch", "later"], None])
def test_many_locked_files(logs, options, monkeypatch, capsys):
    Path("later").mkdir()
    for name in ("damaged", "one", "three", "two"):
        (logs / name).write_bytes(ONE)
    (logs / "zeta").write_bytes(TWO)
    opened, retry = Path.open, streams.retry_permission
    polls, waits = [], []

    def closed(path, *args, **kwargs):
        if path.name == "damaged":
            raise OSError(errno.EIO, os.strerror(errno.EIO), str(path))
        if path.parent.name == "logs" and path.name != "zeta":
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
        return opened(path, *args, **kwargs)

    def counted(operation):
        try:
            return retry(operation)
        except PermissionError:
            waits.append(len(polls))
            raise

    def advance(delay):
        polls.append(capsys.readouterr().out)
        if len(polls) == 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(Path, "open", closed)
    monkeypatch.setattr(streams, "retry_permission", counted)
    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    if options is not None:
        # These files get no second chance, also when hournull then watches another folder.
        assert main([*CMD, *options, "logs"]) == (0 if options else 1)
        assert waits == [0, 0, 0]
        return
    assert main([*CMD, "--watch", "logs", "--watch-settle", "1"]) == 0
    assert waits == [1, 2] and "written 1" in polls[1]
    assert all(ascii(str(Path("logs", name))) in polls[2] for name in ("one", "three", "two"))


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


def test_watch_outage_above(logs, blocked, monkeypatch, capsys):
    (logs / "closed").mkdir()
    closed, parent = Path("logs/closed"), Path("logs")
    blocked[closed] = errno.EACCES
    polls = []

    def advance(delay):
        polls.append(capsys.readouterr().err)
        if len(polls) == 2:
            blocked[parent] = errno.EACCES
        if len(polls) == 4:
            del blocked[parent]
        if len(polls) == 6:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch, "time", SimpleNamespace(monotonic=lambda: len(polls), sleep=advance))
    assert main([*CMD, "--watch", "logs"]) == 0
    for folder, named in ((closed, [0]), (parent, [2])):
        assert [i for i, text in enumerate(polls) if ascii(str(folder)) in text] == named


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
