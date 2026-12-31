# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Poll for settled log files and commit each poll separately."""

import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from pathlib import Path

from hournull.shared_files import retry_permission

from . import folders
from .batch import Importer
from .importing import ingest, start
from .maintenance import maintain


@dataclass
class Observation:
    """The size and modification time of a file, since when it has them, and whether it was read."""

    size: int
    modified: int
    since: float
    read: bool = False


def now() -> datetime:
    """Return the current time in UTC."""
    return datetime.now(UTC)


def report(job: Importer, paths: list[Path], seen: dict[Path, Observation] | None = None) -> bool:
    """Import files, print their reports and return whether any failed.

    Without files, only recover the journal. seen records which files need no further attempt.
    """
    job.sizes.clear()
    if not paths:
        try:
            start(job)
        except Exception:
            print(
                "The journal could not be opened or recovered. "
                "Check the access rights of store.path, then run ingest again.",
                file=sys.stderr,
            )
            return True
        return False
    reports = ingest(job, paths, polling=seen is not None)
    for item in reports:
        if seen is not None:
            seen[item.path].read = not item.retry
        if seen is not None and item.retry and not item.total.records:
            print(ascii(str(item.path)), item.total.line(), item.message)
        else:
            item.show()
    for name, size in sorted(job.sizes.items()):
        print(f"Pack {name!a}. Bytes written {size}.")
    sys.stdout.flush()
    return any(item.failed for item in reports)


def watch(
    job: Importer, directory: Path, interval: float, settle: float, started: datetime
) -> bool:
    """Import each file in a directory once it has not changed for settle seconds.

    Look every interval seconds and run maintenance once per UTC day, until the process is
    interrupted.
    """
    seen: dict[Path, Observation] = {}
    unavailable: set[Path] = set()
    last = started.date()
    failed = False
    while True:
        tick = time.monotonic()
        paths, blocked = folders.scan(directory)
        folders.warn(blocked - unavailable)
        # A failed parent scan tells us nothing about a previous failure below it.
        unavailable = blocked | {
            path for path in unavailable if not blocked.isdisjoint(path.parents)
        }
        current = {}
        if blocked:
            current = {
                path: item for path, item in seen.items() if not blocked.isdisjoint(path.parents)
            }
        ready = []
        patient = True
        for path in paths:
            try:
                look = partial(folders.details, path)
                # Wait for one refused file in each poll. A wait for each would delay every import.
                info = retry_permission(look) if patient else look()
            except OSError as exc:
                patient = patient and not isinstance(exc, PermissionError)
                print(f"hournull could not inspect {str(path)!a}. It will retry.", file=sys.stderr)
                if path in seen:
                    current[path] = seen[path]
                continue
            if not info:
                continue
            item = seen.get(path)
            if not item or (item.size, item.modified) != (info.st_size, info.st_mtime_ns):
                item = Observation(info.st_size, info.st_mtime_ns, time.monotonic())
            elif not item.read and tick - item.since >= settle:
                ready.append(path)
            current[path] = item
        seen = current
        if ready:
            failed |= report(job, ready, seen)
        instant = now()
        # Give the final files of the previous UTC day a poll and a settling period.
        midnight = instant.replace(hour=0, minute=0, second=0, microsecond=0)
        if instant.date() > last and (instant - midnight).total_seconds() >= min(
            interval + settle, timedelta(days=1).total_seconds() - interval
        ):
            maintain(job.backend, job.config.store.retention_days, instant)
            last = instant.date()
        time.sleep(max(0, interval - (time.monotonic() - tick)))
