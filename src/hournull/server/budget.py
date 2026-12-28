# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Stop work on a call that was cancelled or has run out of time."""

from contextvars import ContextVar
from threading import Event
from time import monotonic

from hournull.store.reader import call_deadline

cancelled: ContextVar[Event | None] = ContextVar("cancelled_call", default=None)


class CancelledCall(Exception):
    """The client abandoned this call before its result was prepared."""


def check() -> None:
    """Raise CancelledCall if the current call was cancelled, or TimeoutError if its time is up."""
    signal = cancelled.get()
    if signal is not None and signal.is_set():
        raise CancelledCall
    deadline = call_deadline.get()
    if deadline is not None and monotonic() >= deadline:
        raise TimeoutError
