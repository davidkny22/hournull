# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Stand in for a drive that offers a full flush."""

import os
from types import SimpleNamespace

import pytest

from hournull import durability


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
