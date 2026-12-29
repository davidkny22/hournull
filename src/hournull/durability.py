# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Flush file and directory changes to permanent storage."""

import errno
import os
from importlib import import_module
from types import ModuleType

fcntl: ModuleType | None
try:
    fcntl = import_module("fcntl")
except ModuleNotFoundError:
    fcntl = None


def sync(fd: int) -> None:
    """Flush a file descriptor to disk, and the drive's cache where the system supports it.

    Raise OSError if the flush fails.
    """
    if fcntl is not None and hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(fd, fcntl.F_FULLFSYNC)
            return
        except OSError as exc:
            # ENOTTY is the answer of WebDAV drives on macOS. They ignore locks too, so refuse them.
            if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                raise
    os.fsync(fd)
