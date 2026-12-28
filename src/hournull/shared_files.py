# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Wait briefly for another process to release a shared file."""

from collections.abc import Callable
from time import perf_counter, sleep

# Keep a denied file from delaying a directory scan. Writers need more time
# when several readers take turns holding the destination open.
_READ_LIMIT = 0.5
_WRITE_LIMIT = 10.0
# Start with a millisecond for brief conflicts. Cap the delay at 50 ms so
# a waiting writer still checks for a free handle at short intervals.
_PAUSE = 0.001
_MAX_PAUSE = 0.05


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
