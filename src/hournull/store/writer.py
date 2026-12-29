# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Write durable, immutable partitions before making them visible."""

import json
import os
import re
import stat
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import astuple, dataclass
from datetime import UTC, date, datetime
from functools import lru_cache, partial
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import duckdb

from hournull import durability
from hournull.config.datasets import validate_dataset_name as validate_dataset_name
from hournull.ocsf import get_class
from hournull.shared_files import exists, find, retry_permission

from .contract import ContextRecord, Row, StageReceipt, StoredEvent
from .forms import INDEXED, OBSERVABLES, covered, stored_form
from .layout import CONTEXT, EVENT, connect, relative
from .open_fields import OPAQUE, protect

_INDEX = re.compile(r"(?<=\.)[0-9]+(?=\.|$)")
# Bound both the input and output groups of a merge. DuckDB can exceed the
# byte target for a vector of wide rows or an individual large event.
EVENT_OPTIONS = "FORMAT PARQUET, ROW_GROUP_SIZE_BYTES '8MB', KV_METADATA {hz: ?}"


def _sync_directory(folder: Path) -> None:
    if os.name == "posix":
        fd = os.open(folder, os.O_RDONLY)
        try:
            durability.sync(fd)
        finally:
            os.close(fd)


def _ensure_directory(folder: Path) -> None:
    if not folder.exists() and folder.parent != folder:
        _ensure_directory(folder.parent)
        folder.mkdir(exist_ok=True)
        _sync_directory(folder.parent)


def _discard(path: Path) -> None:
    def discard() -> None:
        if exists(path):
            path.chmod(stat.S_IWRITE | stat.S_IREAD)
            try:
                path.unlink()
            except PermissionError:
                # Do not leave a published part writable while waiting for readers.
                path.chmod(stat.S_IREAD)
                raise

    retry_permission(discard, write=True)


def _write(
    db: duckdb.DuckDBPyConnection,
    path: Path,
    columns: dict[str, str],
    rows: list[tuple[Any, ...]],
    metadata: Row,
) -> int:
    _ensure_directory(path.parent)
    projection = ", ".join(f'unnest(?::{kind}[]) AS "{key}"' for key, kind in columns.items())
    values = [list(col) for col in zip(*rows, strict=True)] if rows else [[] for _ in columns]
    options = EVENT_OPTIONS if columns is EVENT else "FORMAT PARQUET, KV_METADATA {hz: ?}"
    try:
        db.execute(
            f"COPY (SELECT {projection}) TO ? ({options})",
            [*values, str(path), json.dumps(metadata)],
        )
        return seal(path)
    except BaseException:
        _discard(path)
        raise


def seal(path: Path) -> int:
    """Save a file to disk, make it read-only and return its size in bytes."""
    with path.open("r+b") as stream:
        durability.sync(stream.fileno())
    path.chmod(stat.S_IREAD)
    _sync_directory(path.parent)
    return path.stat().st_size


@dataclass(frozen=True, slots=True)
class EncodedEvent:
    """Keep one copy of the event and the columns needed to write it."""

    encoded: str
    time: datetime
    flagged: tuple[str, ...]
    hz_event_id: UUID
    observables: dict[str, tuple[str | None, str]]
    class_uid: int
    activity_id: int
    paths: frozenset[str]

    @property
    def event(self) -> Row:
        """Return the event parsed from its JSON text."""
        data: Row = json.loads(self.encoded)
        return data

    def unpack(self) -> StoredEvent:
        """Return the same event as a StoredEvent."""
        return StoredEvent(self.event, self.time, self.flagged, self.hz_event_id, self.observables)


type Event = StoredEvent | EncodedEvent


def field_names(event: Row) -> frozenset[str]:
    """Return every dotted path in an event.

    Do not look inside objects whose keys come from the log.
    """
    names: set[str] = set()
    _collect(event, names)
    return frozenset(names)


def _collect(value: Any, names: set[str], prefix: str = "") -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            path = prefix + key
            names.add(path)
            if key not in OPAQUE and isinstance(child, (dict, list)):
                _collect(child, names, path + ".")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            path = prefix + str(index)
            names.add(path)
            if isinstance(child, (dict, list)):
                _collect(child, names, path + ".")


class _Summary:
    def __init__(self) -> None:
        self.fields = dict.fromkeys(INDEXED, False)
        self.names: dict[tuple[str, ...], set[str]] = defaultdict(set)
        # The same paths repeat within a file, so remember their flags until it is written.
        self.marked = lru_cache()(covered)

    def event_fields(self) -> list[str]:
        """Return the indexed names that also occur in the events."""
        return [key for key in INDEXED if any(key in paths for paths in self.names.values())]

    def finish(self) -> dict[str, bool]:
        """Return each field name and whether any event flags it."""
        for flags, names in self.names.items():
            for path in names:
                name = _INDEX.sub("0", path)
                self.fields[name] = self.fields.get(name, False) or self.marked(path, flags)
        return self.fields


def _event(item: Event, dataset: str, summary: _Summary) -> tuple[Any, ...]:
    """Return an event as a row of the Parquet file, and add its fields to the summary."""
    flags = item.flagged if isinstance(item, EncodedEvent) else protect(item.event, item.flagged)
    values = {}
    observed = {}
    for key, (raw, path) in item.observables.items():
        value = raw if isinstance(item, EncodedEvent) else stored_form(key, raw)
        if value is not None:
            values[key] = value
            observed[key] = path
            if summary.marked(path, flags):
                summary.fields[key] = True
    if isinstance(item, EncodedEvent):
        summary.names[flags].update(item.paths)
        uid, activity, encoded = item.class_uid, item.activity_id, item.encoded
    else:
        event = item.event
        _collect(event, summary.names[flags])
        uid, activity = event["class_uid"], event["activity_id"]
        encoded = json.dumps(event, allow_nan=False, separators=(",", ":"))
    return (
        item.hz_event_id,
        item.time.astimezone(UTC).replace(tzinfo=None),
        dataset,
        uid,
        activity,
        *(values.get(k) for k in OBSERVABLES),
        encoded,
        list(flags),
        {"key": list(observed), "value": list(observed.values())},
    )


def stage(root: Path, dataset: str, events: Iterable[Event]) -> StageReceipt:
    """Write events to one file for each class and day, which readers do not see yet.

    Return a receipt with the file names. Raise ValueError if the dataset name or an event class is
    invalid. If anything fails, delete the files.
    """
    folder = root / f"dataset={validate_dataset_name(dataset)}"
    groups: dict[tuple[str, date], list[Event]] = defaultdict(list)
    for item in events:
        cls = get_class(
            item.class_uid if isinstance(item, EncodedEvent) else item.event["class_uid"]
        )
        if not cls:
            raise ValueError(
                "An event has an unknown class_uid. Use a class of the OCSF version in use."
            )
        day = item.time.astimezone(UTC).date()
        groups[cls.name, day].append(item)
    names: list[str] = []
    size = 0
    try:
        with connect() as db:
            # Intake assigns event IDs before staging. Queries order by time and ID.
            db.execute("SET preserve_insertion_order = false")
            db.execute("SET threads = 1")
            for (name, day), items in groups.items():
                directory = folder / f"class={name}" / f"date={day}"
                path = directory / f"part-{uuid4()}.parquet.tmp"
                summary = _Summary()
                rows = [_event(item, dataset, summary) for item in items]
                times = [item.time.astimezone(UTC) for item in items]
                metadata = {
                    "fields": summary.finish(),
                    "event_fields": summary.event_fields(),
                    "start": min(times).isoformat(),
                    "end": max(times).isoformat(),
                }
                size += _write(db, path, EVENT, rows, metadata)
                names.append(path.relative_to(root).as_posix())
    except BaseException:
        for name in names:
            _discard(root / name)
        raise
    return StageReceipt(names, size)


def bump_generation(root: Path) -> None:
    """Tell open readers that the files of the store have changed."""
    _ensure_directory(root)
    token = str(uuid4())
    tmp = root / f"_generation-{token}.tmp"
    try:
        tmp.write_text(token, encoding="ascii")
        retry_permission(lambda: tmp.replace(root / "_generation"), write=True)
        _sync_directory(root)
    finally:
        tmp.unlink(missing_ok=True)


def publish(root: Path, staged: list[str]) -> None:
    """Rename staged files so that readers see them.

    Skip a file that was already renamed. Raise ValueError if a name is not that of a staged file.
    """
    files = [root / relative(root, name) for name in staged]
    if any(not p.name.endswith(".parquet.tmp") for p in files):
        raise ValueError("A staged file must end in .parquet.tmp.")
    for tmp in files:
        target = tmp.with_suffix("")
        if exists(tmp) and not exists(target):
            retry_permission(partial(tmp.rename, target), write=True)
        # A previous publisher may have stopped immediately after the rename.
        if exists(target):
            _sync_directory(target.parent)
    if files:
        bump_generation(root)


def replace_context(root: Path, dataset: str, records: Iterable[ContextRecord]) -> None:
    """Write a dataset's context records and replace the earlier ones."""
    folder = root / f"dataset={validate_dataset_name(dataset)}-context"
    path = folder / f"context-{uuid4()}.parquet.tmp"
    metadata = {"replaces": sorted(p.name for p in find(folder, "context-*.parquet"))}
    with connect() as db:
        _write(db, path, CONTEXT, [astuple(record) for record in records], metadata)
    publish(root, [path.relative_to(root).as_posix()])
