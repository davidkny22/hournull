# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Wait briefly for another process to release a shared file, and tell a missing one apart."""

import errno
import os
import stat
from collections.abc import Callable, Iterator
from fnmatch import fnmatch
from pathlib import Path
from time import perf_counter, sleep

# Keep a denied file from delaying a directory scan. Writers need more time
# when several readers take turns holding the destination open.
_READ_LIMIT = 0.5
_WRITE_LIMIT = 10.0
# Start with a millisecond for brief conflicts. Cap the delay at 50 ms so
# a waiting writer still checks for a free handle at short intervals.
_PAUSE = 0.001
_MAX_PAUSE = 0.05


# Unless its support for long paths is on, Windows reports a folder whose path has this length as
# missing, with the code for a missing folder, and a file from 260 on. It counts UTF-16 units, two
# for an emoji.
_LONG = 256
# Windows gives these codes when it cannot reach a file server or finds no share of that name.
_NO_SERVER = (53, 67)
# Windows gives these codes for a link to an invalid name and for a link that leads to itself.
_LEADS_NOWHERE = (123, 1921)


def gone(error: OSError, path: Path) -> bool:
    """Return whether nothing has a name. Windows also calls some names missing that are there."""
    code = getattr(error, "winerror", None)
    if error.errno != errno.ENOENT or code in _NO_SERVER:
        return False
    units = len(os.path.abspath(path).encode("utf-16-le", "surrogatepass")) // 2
    if code != 3 or units < _LONG:
        return True
    # The code is right if the folder above is missing too.
    try:
        return not exists(path.parent)
    except OSError:
        return False


def missing(error: OSError, path: Path) -> bool:
    """Return whether a path leads nowhere: nothing has the name, or it is a broken link."""
    nowhere = getattr(error, "winerror", None) in _LEADS_NOWHERE
    return nowhere or error.errno in (errno.ENOTDIR, errno.ELOOP) or gone(error, path)


def _mode(path: Path) -> int:
    # On Python 3.14 and later, Path.exists, is_file and is_dir answer False to every error, so a
    # drive that does not respond for a moment would look like a missing file.
    try:
        return path.stat().st_mode
    except OSError as exc:
        if missing(exc, path):
            return 0
        raise


def exists(path: Path) -> bool:
    """Return whether something is at a path. Raise OSError when the system gives no answer."""
    return bool(_mode(path))


def is_file(path: Path) -> bool:
    """Return whether a path leads to a file. Raise OSError when the system gives no answer."""
    return stat.S_ISREG(_mode(path))


def is_dir(path: Path) -> bool:
    """Return whether a path leads to a folder. Raise OSError when the system gives no answer."""
    return stat.S_ISDIR(_mode(path))


def find(folder: Path, pattern: str) -> Iterator[Path]:
    """Yield what Path.glob finds, but raise OSError when the system does not list a folder.

    A folder that is not there holds nothing.
    """
    try:
        entries = retry_permission(lambda: _entries(folder))
    except OSError:
        # For a missing folder, a listing on Windows gives the code of a path that is too long.
        if not is_dir(folder):
            return
        raise
    first, _, rest = pattern.partition("/")
    if first == "**":
        yield from find(folder, rest)
    for entry in entries:
        if first == "**":
            if entry.is_dir(follow_symlinks=False):
                yield from find(folder / entry.name, pattern)
        elif fnmatch(entry.name, first):
            path = folder / entry.name
            yield from find(path, rest) if rest else (path,)


def _entries(folder: Path) -> list[os.DirEntry[str]]:
    with os.scandir(folder) as entries:
        return list(entries)


def retry_permission[T](operation: Callable[[], T], *, write: bool = False) -> T:
    """Run a file operation and return its result, trying again while it raises PermissionError.

    Raise the last PermissionError after a short time, or a longer one with `write`.
    """
    deadline = perf_counter() + (_WRITE_LIMIT if write else _READ_LIMIT)
    pause = _PAUSE
    while True:
        try:
            return operation()
        except PermissionError:
            remaining = deadline - perf_counter()
            if remaining <= 0:
                raise
            sleep(min(pause, remaining))
            if write:
                pause = min(pause * 2, _MAX_PAUSE)
            if perf_counter() >= deadline:
                raise
