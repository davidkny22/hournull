# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Show the cause of a failure without dumping requests or responses."""

import os
import re
import sys

from hournull.agents.stream import IsolationError
from hournull.models import ProviderError, ProviderRefusal


def cause(exc: Exception) -> Exception:
    """Return the first failure inside an exception group, or the exception itself.

    A ProviderRefusal comes first wherever it stands in the group.
    """
    if isinstance(exc, ExceptionGroup):
        errors = [cause(child) for child in exc.exceptions]
        return next((e for e in errors if isinstance(e, ProviderRefusal)), errors[0])
    return exc


def diagnostic(exc: Exception) -> str:
    """Return the message of an exception.

    A fixed sentence replaces a message that may hold log data or a credential.
    """
    if isinstance(exc, ProviderError) and str(exc):
        return str(exc)
    if isinstance(exc, IsolationError):
        return str(exc)
    if isinstance(exc, OSError) and exc.errno is not None:
        return os.strerror(exc.errno)
    if isinstance(exc, BrokenPipeError):
        return (
            "The pipe to the server closed. Start its command by hand to see why, "
            "then run the same command again."
        )
    if isinstance(exc, ConnectionError):
        return (
            "The connection to the server closed. Check that the server is running, "
            "then run the same command again."
        )
    # A constant diagnostic from the raising function cannot interpolate log data.
    trace = exc.__traceback__
    while trace and trace.tb_next:
        trace = trace.tb_next
    if trace and len(exc.args) == 1 and isinstance(exc.args[0], str):
        message = exc.args[0]
        if any(message is literal for literal in trace.tb_frame.f_code.co_consts) and not re.search(
            r"(?i)authorization|api[-_ ]?key|bearer |cookie|[\r\n]", message
        ):
            return message
    return (
        "The message is not shown because it may hold private data. "
        "Look for the full error in the log of the server or the provider."
    )


def report_error(exc: Exception) -> str:
    """Print the error to stderr and return the name of its type."""
    kind = type(exc).__name__
    message = diagnostic(exc).encode("ascii", "backslashreplace").decode()
    print(f"{kind}: {message}", file=sys.stderr, flush=True)
    return kind
