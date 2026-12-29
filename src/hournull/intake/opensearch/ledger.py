# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep each minute's identifiers on disk and replay durable publication."""

import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from functools import partial
from pathlib import Path
from uuid import uuid4

from hournull.shared_files import exists, retry_permission
from hournull.store.layout import component
from hournull.store.removal import checked
from hournull.store.writer import _ensure_directory, _sync_directory

from ..journal import Record
from .transport import SourceError


def folder(root: Path, name: str) -> Path:
    """Return the folder for the record IDs of a source. Raise ValueError when it is a link."""
    return checked(root, root / "_sources" / component(name))


def replay(root: Path, record: Record) -> None:
    """Put the ID files of a journal record in place and remove those of finished minutes.

    Repeating this is safe.
    """
    directory = folder(root, record["source"])
    for key, file in record.get("identifiers", {}).items():
        tmp = checked(root, directory / component(file))
        target = checked(root, directory / f"{int(key)}.sqlite")
        if exists(tmp):
            retry_permission(partial(tmp.replace, target), write=True)
    for minute in record.get("finished", []):
        path = checked(root, directory / f"{int(minute)}.sqlite")
        retry_permission(partial(path.unlink, missing_ok=True), write=True)
    if directory.exists():
        _sync_directory(directory)


@contextmanager
def ledger(directory: Path, minute: int, count: int, tmp: Path) -> Iterator[sqlite3.Connection]:
    """Open a private copy of the ID file of a minute.

    Save the copy when the block ends without an error. Raise SourceError when the file does not
    hold count IDs.
    """
    _ensure_directory(directory)
    if count:
        shutil.copyfile(checked(directory, directory / f"{minute}.sqlite"), tmp)
    with closing(sqlite3.connect(tmp)) as db:
        # Only a private copy is modified. A crash before commit abandons the copy.
        db.execute("PRAGMA journal_mode=OFF")
        db.execute("PRAGMA temp_store=FILE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS ids (idx TEXT,id TEXT,PRIMARY KEY(idx,id)) WITHOUT ROWID"
        )
        if db.execute("SELECT count(*) FROM ids").fetchone() != (count,):
            raise SourceError(
                "The stored record ids do not match the journal. "
                "Drop the dataset and import it again."
            )
        db.execute("CREATE TEMP TABLE seen (idx TEXT,id TEXT,PRIMARY KEY(idx,id)) WITHOUT ROWID")
        yield db
        db.commit()
    _sync_directory(directory)


def temporary(directory: Path) -> Path:
    """Return an unused path for a private copy."""
    return directory / f"{uuid4()}.tmp"
