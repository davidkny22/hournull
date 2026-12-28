# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Import completed UTC minutes from one OpenSearch source."""

import argparse
import sys
import time
from datetime import UTC, datetime

from hournull.cli import CommandError
from hournull.store.locks import Busy

from .. import watch
from ..batch import Importer
from ..journal import BackendMismatch, RecoveryError, journal_lock, source_lock
from ..maintenance import maintain
from .client import connect
from .history import Changed, history
from .poll import Poll
from .transport import SourceError


def minute(value: str) -> int:
    """Return an ISO 8601 time in epoch milliseconds. A time without an offset counts as UTC.

    Raise ArgumentTypeError when the time is invalid or does not fall on a full minute.
    """
    try:
        instant = datetime.fromisoformat(value)
        if instant.second or instant.microsecond:
            raise ValueError
        if instant.tzinfo is None:
            instant = instant.replace(tzinfo=UTC)
        return int(instant.timestamp()) * 1000
    except (ValueError, OverflowError) as exc:
        raise argparse.ArgumentTypeError("Supply an ISO 8601 time on a minute boundary.") from exc


def run(
    job: Importer, name: str, since: int | None, follow: bool, interval: float, started: datetime
) -> int:
    """Import a source once and return 0, or repeat every interval seconds with follow.

    With follow, retry journal recovery errors and transient failures after the first pass.
    Raise BackendMismatch for a different store and CommandError for other fatal errors.
    """
    store = job.config.store
    source = job.config.sources[name]
    try:
        with source_lock(store.path, name), connect(source) as client:
            last = started.date()
            previous = None
            state = None
            while True:
                tick = time.monotonic()
                now = watch.now()
                if now.date() > last:
                    maintain(job.backend, store.retention_days, now)
                    last = now.date()
                try:
                    recovering = state is None and previous is not None
                    if state is None:
                        with journal_lock(store.path, job.backend) as records:
                            state = history(records, name, source)
                        del records
                    previous = Poll(job, name, state).run(client, now, since, previous)
                    if recovering:
                        print(f"Source {name!a} is responding again.")
                except (Changed, Busy, BackendMismatch):
                    raise
                except Exception as exc:
                    error = failure(name, exc)
                    if not follow or (previous is None and not isinstance(exc, RecoveryError)):
                        raise error from None
                    print(error, file=sys.stderr, flush=True)
                    # A failed publication may have reached the journal.
                    state = None
                sys.stdout.flush()
                if not follow:
                    return 0
                time.sleep(max(0, interval - (time.monotonic() - tick)))
    except Busy as exc:
        raise CommandError(
            f"Another import holds the lock for source {name!a}. Stop it or wait until it ends."
        ) from exc
    except (CommandError, BackendMismatch):
        raise
    except Exception as exc:
        raise failure(name, exc) from None


def failure(name: str, exc: Exception) -> CommandError:
    """Return the error to show for a failed source, without any text that the server sent."""
    if isinstance(exc, CommandError):
        return exc
    if isinstance(exc, SourceError):
        reason = str(exc)
    elif isinstance(exc, (KeyError, TypeError, ValueError, IndexError)):
        reason = (
            "OpenSearch returned a partial or invalid answer. "
            "Check the health of its shards and run ingest again."
        )
    else:
        reason = "hournull could not stage or publish the import. Check the store and retry."
    return CommandError(f"Source {name!a} failed. {reason}")
