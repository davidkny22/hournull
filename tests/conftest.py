# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Prepare TLS, and stand in for a drive that offers a full flush or does not answer."""

import errno
import os
import ssl
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from hournull import durability

# With Python 3.15 on Windows, the first TLS context of a process needs SYSTEMROOT, and later ones
# do not. Create it before a test clears the environment.
ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


class FullSaves(list):
    """The number and size of each file at the moment of a full flush."""

    def hold(self, path, size=None):
        """Return whether a file was flushed at a size, by default at the size it has now."""
        info = path.stat()
        return (info.st_ino, info.st_size if size is None else size) in self


@pytest.fixture
def full_saves(monkeypatch):
    """Return the full flushes so far. An ordinary flush fails the test at its end."""
    full, plain = FullSaves(), []

    def save(fd, command):
        info = os.fstat(fd)
        full.append((info.st_ino, info.st_size))

    monkeypatch.setattr(durability, "fcntl", SimpleNamespace(F_FULLFSYNC=object(), fcntl=save))
    monkeypatch.setattr(os, "fsync", plain.append)
    yield full
    assert not plain


@pytest.fixture
def unanswered(monkeypatch):
    """Return a context in which the drive does not answer questions about names with one ending.

    With `code`, it is a file server for which Windows gives this code and reports a missing file.
    With `listing`, the drive answers questions and only does not list the folders of that name.
    """

    @contextmanager
    def silent(ending, code=None, listing=False):
        scandir = os.scandir

        def ask(method, answer):
            original = getattr(Path, method)

            def reply(path, **kwargs):
                return answer() if path.name.endswith(ending) else original(path, **kwargs)

            patch.setattr(Path, method, reply)

        def fail(path=None):
            number = errno.ENOENT if code else errno.ETIMEDOUT
            error = OSError(number, os.strerror(number), path)
            error.winerror = code
            raise error

        def scan(path="."):
            if not isinstance(path, int) and Path(path).name.endswith(ending):
                fail(str(path))
            return scandir(path)

        with monkeypatch.context() as patch:
            if listing:
                patch.setattr(os, "scandir", scan)
                yield
                return
            # Python 3.14 and later answer False where the system gives an error.
            for method in ("exists", "is_file", "is_dir"):
                ask(method, lambda: False)
            ask("stat", fail)
            yield

    return silent
