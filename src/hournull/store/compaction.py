# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Combine immutable partitions and retire superseded files."""

import json
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from uuid import uuid4

import duckdb

from hournull.config.schema import Scope

from . import writer
from .catalog import Part, parts, summarize
from .layout import connect
from .removal import checked, remove


def merge(db: duckdb.DuckDBPyConnection, root: Path, files: list[Part]) -> None:
    """Write the files of a partition as one file, publish it and remove the old ones.

    Raise ValueError if the files have no time range. If writing the new file fails, keep the old
    ones.
    """
    summary = summarize(files)
    if not summary.time_from or not summary.time_to:
        raise ValueError("The partition lacks its time range.")
    metadata = {
        "start": summary.time_from.isoformat(),
        "end": summary.time_to.isoformat(),
        "fields": summary.fields[summary.classes[0]],
        "replaces": [part.path.name for part in files],
    }
    if summary.event_fields is not None:
        metadata["event_fields"] = sorted(summary.event_fields)
    path = files[0].path.with_name(f"merged-{uuid4()}.parquet.tmp")
    try:
        db.execute(
            "COPY (SELECT * FROM read_parquet(?, hive_partitioning=false)) "  # noqa: S608
            f"TO ? ({writer.EVENT_OPTIONS})",
            [[str(part.path) for part in files], str(path), json.dumps(metadata)],
        )
        writer.seal(path)
        writer.publish(root, [path.relative_to(root).as_posix()])
        if not path.with_suffix("").is_file():
            raise FileNotFoundError("The merged file is missing.")
    except BaseException:
        writer._discard(path)
        raise
    for part in files:
        remove(root, part.path)


def warn(day: date, action: str, error: Exception) -> None:
    """Print that some maintenance failed and will be tried again, without the error's own text."""
    # Exception messages can contain log values and line breaks.
    reason = ascii(type(error).__name__)[1:-1]
    if isinstance(error, OSError) and error.errno is not None:
        reason += f" (errno {error.errno})"
    print(
        f"hournull could not finish {action} for {day} because of {reason}. "
        "It will try again later.",
        file=sys.stderr,
    )


@contextmanager
def _attempt(day: date, action: str) -> Iterator[None]:
    try:
        yield
    except Exception as error:
        warn(day, action, error)


def maintain_partitions(
    root: Path,
    today: date,
    retention: int,
    public: set[str],
    datasets: set[str] | None = None,
    *,
    all_days: bool = False,
) -> None:
    """Remove replaced and expired files, then merge the files of each past day.

    Events expire after `retention` days, or never if it is 0. Datasets in `public` never expire.
    `datasets` limits the work to those names, and `all_days` also merges the current day. Print
    each failure and go on.
    """
    folders = [*root.glob("dataset=*-context"), *root.glob("dataset=*/class=*/date=*")]
    pending = []
    scope = Scope(datasets=("*",), classes=("*",))
    with connect() as db:
        db.execute("SET enable_progress_bar = false")
        db.execute("SET temp_directory = ?", [str(checked(root, root / "_spill"))])
        db.execute("SET threads = 1")
        db.execute("SET preserve_insertion_order = false")
        db.execute("SET memory_limit = '256MB'")
        for folder in folders:
            context = folder.name.endswith("-context")
            if datasets is not None:
                dataset = folder.relative_to(root).parts[0].removeprefix("dataset=")
                if dataset.removesuffix("-context") not in datasets:
                    continue
            day = today
            try:
                if not context:
                    day = date.fromisoformat(folder.name.removeprefix("date="))
                paths = tuple(
                    checked(root, p)
                    for p in folder.glob("*.parquet")
                    if p.name.startswith("context-" if context else ("part-", "merged-"))
                )
                if not paths:
                    continue
                live = parts(db, root, scope, paths)
                old = set(paths) - {part.path for part in live}
                if old:
                    writer.bump_generation(root)
                    for path in old:
                        remove(root, path)
                if not context and live:
                    pending.append((day, live))
            except Exception as error:
                # Keep the replacement if any file it hides is still open.
                warn(day, "partition cleanup", error)
        compact = []
        for day, live in pending:
            if retention and (today - day).days > retention and live[0].dataset not in public:
                with _attempt(day, "retention"):
                    from hournull.bench.poison.overlay import retire

                    retire(root, [part.path for part in live])
                    for part in live:
                        remove(root, part.path)
            elif (all_days or day < today) and len(live) > 1:
                compact.append((day, live))
        for day, files in compact:
            with _attempt(day, "compaction"):
                merge(db, root, files)
