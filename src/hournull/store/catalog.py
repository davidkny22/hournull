# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Resolve immutable files and combine their field summaries."""

import json
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from pathlib import Path

import duckdb

from hournull.config.schema import Scope
from hournull.ocsf import get_class
from hournull.shared_files import exists, find, retry_permission

from .contract import Row, StoreSchema
from .layout import CONTEXT, EVENT, component
from .open_fields import OPAQUE, parent


@dataclass(frozen=True)
class Part:
    """Describe a store file. `cls` is None for a context file."""

    path: Path
    dataset: str
    cls: str | None
    metadata: Row


def snapshot_files(
    root: Path, variant: str, snapshot: Path | None, whole: bool = True
) -> tuple[Path, ...] | None:
    """Return the files of a snapshot, or None for clean logs without a snapshot.

    For a poisoned variant, return its copy of each file that has one. With `whole`, raise
    FileNotFoundError if a file is missing. Raise ValueError if a path leaves the store.
    """
    if snapshot is None and variant == "clean":
        return None
    overlay = root / "_overlay"
    data = json.loads(retry_permission((snapshot or overlay / "manifest.json").read_bytes))
    names = data["snapshot"] if isinstance(data, dict) else data
    result = []
    for name in names:
        rel = Path(name)
        if rel.anchor or ".." in rel.parts:
            raise ValueError(
                f"Snapshot file {name!a} must use a relative path without .. components. Use "
                "paths relative to store.path."
            )
        path = root / rel
        if whole and not retry_permission(path.is_file):
            raise FileNotFoundError(path)
        if variant != "clean":
            copy = overlay / component(variant) / rel
            if retry_permission(partial(exists, copy)):
                path = copy
        result.append(path)
    return tuple(result)


def _identity(path: Path) -> tuple[str, str | None]:
    """Return the dataset and class in a file's path. The class is None for context."""
    if path.name.startswith("context-") and path.parent.name.endswith("-context"):
        dataset = path.parent.name.removeprefix("dataset=").removesuffix("-context")
        return dataset, None
    return path.parents[2].name.removeprefix("dataset="), path.parents[1].name.removeprefix(
        "class="
    )


def _allows(grants: tuple[str, ...], name: str) -> bool:
    return "*" in grants or name in grants


def _granted(folder: Path, scope: Scope) -> Iterator[Path]:
    """Yield the files in a dataset's folder that the scope may read, and open no other folder."""
    dataset = folder.name.removeprefix("dataset=")
    if dataset.endswith("-context"):
        if _allows(scope.datasets, dataset.removesuffix("-context")):
            yield from find(folder, "context-*.parquet")
    elif _allows(scope.datasets, dataset):
        for group in find(folder, "class=*"):
            if _allows(scope.classes, group.name.removeprefix("class=")):
                yield from find(group, "date=*/*.parquet")


def parts(
    db: duckdb.DuckDBPyConnection, root: Path, scope: Scope, fixed: tuple[Path, ...] | None
) -> list[Part]:
    """Return the files that the scope may read, without files that a later one replaces.

    Read only the `fixed` files if they are given. Raise ValueError if a file is not a store file or
    is reached through a link.
    """
    candidates = (
        fixed
        if fixed is not None
        else (path for folder in find(root, "dataset=*") for path in _granted(folder, scope))
    )
    selected = {}
    for path in candidates:
        rel = path.relative_to(root)
        if rel.parts[0] == "_overlay":
            rel = Path(*rel.parts[2:])
        if not (
            (rel.match("dataset=*/class=*/date=*/*.parquet") and len(rel.parts) == 4)
            or (rel.match("dataset=*-context/context-*.parquet") and len(rel.parts) == 2)
        ):
            raise ValueError(
                f"{str(rel)!a} is not a store file. "
                "List only event and context files in the snapshot."
            )
        dataset, cls = _identity(path)
        if _allows(scope.datasets, dataset) and (cls is None or _allows(scope.classes, cls)):
            selected[path] = (dataset, cls)
    meta: dict[Path, Row] = {}
    replaced: set[Path] = set()

    def read(paths: list[Path]) -> None:
        for path in paths:
            if retry_permission(partial(path.resolve, strict=True)) != path:
                raise ValueError(
                    f"Store file {str(path)!a} redirects to another path. "
                    "Replace the link with a regular file."
                )
        if paths:
            query = "SELECT * FROM parquet_kv_metadata(?)", [[str(p) for p in paths]]
            try:
                rows = db.execute(*query).fetchall()
            except duckdb.IOException:
                # DuckDB raises the same error for every cause. The system names the file and why.
                for path in paths:
                    with path.open("rb"):
                        pass
                # Another program held the file for a moment only.
                rows = db.execute(*query).fetchall()
            for filename, key, value in rows:
                if key == b"hz":
                    meta[Path(filename)] = json.loads(value)

    groups: dict[Path, list[Path]] = defaultdict(list)
    for path in selected:
        if path.name.startswith(("merged-", "context-")):
            groups[path.parent].append(path)
    # Batch the usual case of one replacement per folder. Where several
    # coexist, try the newest first. Only metadata decides what to skip.
    read([paths[0] for paths in groups.values() if len(paths) == 1])
    for path, row in meta.items():
        replaced.update(path.with_name(n) for n in row.get("replaces", []))
    for paths in groups.values():
        if len(paths) < 2:
            continue
        failures: dict[Path, Exception] = {}
        times = {}
        for path in paths:
            try:
                times[path] = retry_permission(path.lstat).st_mtime_ns
            except OSError as exc:
                failures[path] = exc
        for path in sorted(times, key=times.__getitem__, reverse=True):
            if path in replaced:
                continue
            try:
                read([path])
            except (OSError, duckdb.IOException) as exc:
                failures[path] = exc
            else:
                replaced.update(path.with_name(n) for n in meta[path].get("replaces", []))
        for path, error in failures.items():
            if path not in replaced:
                raise error
    read([p for p in selected if p not in replaced and p not in meta])
    return [Part(p, *selected[p], meta[p]) for p in sorted(selected.keys() - replaced)]


def summarize(files: list[Part], classes: tuple[str, ...] | None = None) -> StoreSchema:
    """Combine the fields, classes, datasets and times of files into one schema.

    With `classes`, count only the files of those classes.
    """
    datasets = set()
    fields: dict[str, dict[str, bool]] = {}
    event_fields: set[str] | None = set()
    starts = []
    ends = []
    for part in files:
        if classes is not None and part.cls not in classes:
            continue
        datasets.add(part.dataset)
        if part.cls is None:
            continue
        if "event_fields" not in part.metadata:
            event_fields = None
        elif event_fields is not None:
            event_fields.update(part.metadata["event_fields"])
        group = fields.setdefault(part.cls, {})
        for name, flag in part.metadata["fields"].items():
            name = parent(name)
            group[name] = group.get(name, False) or flag or name.split(".")[-1] in OPAQUE
        starts.append(datetime.fromisoformat(part.metadata["start"]))
        ends.append(datetime.fromisoformat(part.metadata["end"]))
    return StoreSchema(
        tuple(sorted(datasets)),
        tuple(sorted(fields)),
        fields,
        min(starts, default=None),
        max(ends, default=None),
        frozenset(event_fields) if event_fields is not None else None,
    )


EVENT_COLUMNS = tuple(name for name in EVENT if name != "observed")
CONTEXT_COLUMNS = tuple(CONTEXT)


def views(db: duckdb.DuckDBPyConnection, files: list[Part]) -> None:
    """Create the `events` and `context` views over the files.

    Raise ValueError if a class is unknown.
    """
    for view, columns in (("event_parts", EVENT), ("context", CONTEXT)):
        names = [str(f.path) for f in files if (f.cls is None) == (view == "context")]
        if names:
            relation = db.read_parquet(names, hive_partitioning=False)
            if view == "event_parts":
                ids = set()
                for name in {f.cls for f in files if f.cls is not None}:
                    cls = get_class(name)
                    if cls is None:
                        raise ValueError(
                            f"Unknown OCSF class {name!a}. Move its class folder out of the store."
                        )
                    ids.add(cls.uid)
                relation = relation.filter("class_uid IN (" + ",".join(map(str, ids)) + ")")
            relation.create_view(view)
        else:
            projection = ", ".join(f'NULL::{kind} AS "{k}"' for k, kind in columns.items())
            db.execute(f"CREATE VIEW {view} AS SELECT {projection} WHERE false")
    projection = ", ".join(f'"{name}"' for name in EVENT_COLUMNS)
    db.execute(f"CREATE VIEW events AS SELECT {projection} FROM event_parts")  # noqa: S608
