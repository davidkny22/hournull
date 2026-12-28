# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Interrupt a call on its own connection when its budget expires."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event, Thread
from time import monotonic

import duckdb

call_deadline: ContextVar[float | None] = ContextVar("call_deadline", default=None)


def check_deadline() -> None:
    """Raise TimeoutError if the current call has run out of time."""
    deadline = call_deadline.get()
    if deadline is not None and monotonic() >= deadline:
        raise TimeoutError("The call exceeded max_seconds.")


@contextmanager
def watchdog(db: duckdb.DuckDBPyConnection, deadline: float) -> Iterator[None]:
    """Interrupt the database if a with block runs past the deadline, and raise TimeoutError.

    The deadline is a time.monotonic() value.
    """
    stopped = Event()

    def interrupt() -> None:
        if stopped.wait(deadline - monotonic()):
            return
        # An interrupt between two statements has no effect on the next statement.
        while not stopped.is_set():
            db.interrupt()
            if stopped.wait(0.01):
                return

    if monotonic() >= deadline:
        raise TimeoutError("The call exceeded max_seconds.")
    thread = Thread(target=interrupt, daemon=True)
    thread.start()
    token = call_deadline.set(deadline)
    try:
        yield
        if monotonic() >= deadline:
            raise TimeoutError("The call exceeded max_seconds.")
    except duckdb.InterruptException as exc:
        raise TimeoutError("The call exceeded max_seconds.") from exc
    finally:
        call_deadline.reset(token)
        stopped.set()
        thread.join(timeout=1)
