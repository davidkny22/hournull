# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Let one process at a time use a shared resource, with a lock file for each resource."""

import errno
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .writer import _ensure_directory

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl


class Busy(Exception):
    """Another process owns the lock."""


@contextmanager
def exclusive(path: Path, *, wait: bool = False) -> Iterator[None]:
    """Hold a lock file for the length of a with block.

    With `wait`, wait until it is free and print a notice after a second. Otherwise raise Busy if
    another process holds it.
    """
    _ensure_directory(path.parent)
    with path.open("a+b") as lock:
        lock.seek(0)
        notified = False
        started = time.monotonic()
        while True:
            try:
                if sys.platform == "win32":
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError as exc:
                if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                    raise
                if not wait:
                    raise Busy(path) from exc
                if not notified and time.monotonic() - started >= 1:
                    print(
                        f"hournull is waiting for another process to release {path.name}.",
                        file=sys.stderr,
                        flush=True,
                    )
                    notified = True
                # Poll ten times a second so short commits do not need a full second to resume.
                time.sleep(0.1)
        try:
            yield
        finally:
            if sys.platform == "win32":
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock, fcntl.LOCK_UN)
