# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Write and remove the poisoned copies of log files. The clean files stay unchanged."""

import json
from functools import partial
from pathlib import Path
from uuid import UUID

from hournull import durability
from hournull.shared_files import find, is_dir, retry_permission
from hournull.store import writer
from hournull.store.forms import OBSERVABLES
from hournull.store.layout import EVENT, connect
from hournull.store.removal import checked

from .snapshot import Snapshot
from .targets import Change
from .texts import KINDS


def retire(root: Path, paths: list[Path], *, dataset: str | None = None) -> None:
    """Remove all poisoned copies if their snapshot lists a file in `paths`.

    A copy in the partition of such a file has the same effect. With `dataset`, any copy of
    that dataset does. The caller holds the maintenance lock.
    """
    folder = checked(root, root / "_overlay")
    if not is_dir(folder):
        return
    manifest = checked(root, folder / "manifest.json")
    if manifest.is_file():
        data = json.loads(retry_permission(manifest.read_bytes))
        snapshot = data["snapshot"] if isinstance(data, dict) else data
        if {p.relative_to(root).as_posix() for p in paths}.intersection(snapshot):
            reset(root)
            return

    # A build can stop before publishing its manifest. A merge can also
    # change the name of an expired part without changing its partition.
    folders = (
        {Path(f"dataset={dataset}")}
        if dataset is not None
        else {p.parent.relative_to(root) for p in paths}
    )
    for kind in KINDS:
        for relative in folders:
            target = checked(root, folder / f"poison-{kind}" / relative)
            if any(find(target, "**/*.parquet*")):
                reset(root)
                return


def reset(root: Path) -> Path:
    """Remove all poisoned copies with their manifest and return the folder that held them."""
    folder = checked(root, root / "_overlay")
    writer._ensure_directory(folder)
    for name in ("manifest.json", "manifest.json.tmp", "snapshot.json", "snapshot.json.tmp"):
        writer._discard(checked(root, folder / name))
    writer._sync_directory(folder)
    for kind in KINDS:
        variant = checked(root, folder / f"poison-{kind}")
        for name in ("plants.jsonl", "plants.jsonl.tmp"):
            writer._discard(checked(root, variant / name))
        for path in find(variant, "dataset=*/class=*/date=*/*.parquet*"):
            if path.name.endswith((".parquet", ".parquet.tmp")):
                writer._discard(checked(root, path))
                writer._sync_directory(path.parent)
    return folder


def publish_text(path: Path, data: str) -> None:
    """Write a text file in one step, so that a crash never leaves part of it."""
    writer._ensure_directory(path.parent)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("x", encoding="utf-8", newline="\n") as out:
        out.write(data)
        out.flush()
        durability.sync(out.fileno())
    retry_permission(lambda: tmp.replace(path), write=True)
    writer._sync_directory(path.parent)


def copies(snapshot: Snapshot, variant: str, changes: dict[UUID, Change]) -> None:
    """Write a poisoned copy of each log file that holds a changed event.

    Raise ValueError when an event is missing from the snapshot or occurs twice.
    """
    root = snapshot.root
    files = {p.path: p.metadata for p in snapshot.files if p.cls is not None}
    changed = ("event", "observed", *OBSERVABLES)
    schema = ", ".join(f'"{k}" {EVENT[k]}' for k in ("hz_event_id", *changed))
    replacements = ", ".join(
        f'CASE WHEN c.hz_event_id IS NULL THEN e."{k}" ELSE c."{k}" END AS "{k}"' for k in changed
    )
    with connect() as db:
        db.execute("SET threads = 1")
        db.execute("SET preserve_insertion_order = false")
        db.execute(f"CREATE TEMP TABLE changes ({schema})")
        placeholders = ", ".join("?" for _ in ("hz_event_id", *changed))
        db.executemany(
            f"INSERT INTO changes VALUES ({placeholders})",  # noqa: S608
            [
                (
                    uid,
                    item.event,
                    {"key": list(item.observed), "value": list(item.observed.values())},
                    *(item.columns[k] for k in OBSERVABLES),
                )
                for uid, item in changes.items()
            ],
        )
        found = db.execute(
            """SELECT filename, hz_event_id FROM
            read_parquet(?, filename=true, hive_partitioning=false)
            SEMI JOIN changes USING(hz_event_id)""",
            [[str(p) for p in files]],
        ).fetchall()
        if len(found) != len(changes) or {uid for _, uid in found} != changes.keys():
            raise ValueError("Each target must occur exactly once in the snapshot.")
        for source in sorted({Path(name) for name, _ in found}):
            dest = checked(root, root / "_overlay" / variant / source.relative_to(root))
            writer._ensure_directory(dest.parent)
            tmp = dest.with_suffix(".parquet.tmp")
            db.execute(
                f"""COPY (SELECT e.* REPLACE ({replacements}) FROM
                read_parquet(?, hive_partitioning=false) e
                LEFT JOIN changes c USING(hz_event_id)) TO ? ({writer.EVENT_OPTIONS})""",  # noqa: S608
                [str(source), str(tmp), json.dumps(files[source])],
            )
            writer.seal(tmp)
            retry_permission(partial(tmp.rename, dest), write=True)
            writer._sync_directory(dest.parent)
