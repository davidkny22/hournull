# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Clean up the built-in store: abandoned files, small files of past days and old events."""

import sys
from datetime import datetime

from hournull.plugins import UnreadableFolder
from hournull.store import DuckDBBackend
from hournull.store.compaction import maintain_partitions, warn
from hournull.store.contract import Backend
from hournull.store.locks import Busy

from .datasets import load_manifests
from .journal import BackendMismatch, journal_lock, maintenance_lock
from .staging import clear_staging


def maintain(backend: Backend, retention_days: int, now: datetime) -> None:
    """Remove abandoned files, merge the files of past days and delete events past retention_days.

    Keep the events of every dataset that a dataset list names. Do nothing for another backend.
    Raise BackendMismatch when the journal belongs to another store, and print any other failure.
    """
    if not isinstance(backend, DuckDBBackend):
        return
    root = backend.root
    try:
        with maintenance_lock(root):
            public = {
                name
                for manifest in load_manifests()
                for names in manifest.profiles.values()
                for name in names
            }
            with journal_lock(root, backend) as records:
                clear_staging(root, now, records)
            maintain_partitions(root, now.date(), retention_days, public)
    except BackendMismatch:
        raise
    except Busy:
        print(
            "hournull skipped maintenance because the maintenance lock is held. "
            "Run ingest again after the lock is released.",
            file=sys.stderr,
        )
    except UnreadableFolder as error:
        print(f"hournull skipped maintenance and will try again later. {error}", file=sys.stderr)
    except Exception as error:
        warn(now.date(), "maintenance", error)
