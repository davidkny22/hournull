# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Define the columns of the store, open its connections and check its file names."""

import os
from pathlib import Path

import duckdb

from .forms import OBSERVABLES

EVENT = {
    "hz_event_id": "UUID",
    "time": "TIMESTAMP",
    "dataset": "VARCHAR",
    "class_uid": "INTEGER",
    "activity_id": "INTEGER",
    **dict.fromkeys(OBSERVABLES, "VARCHAR"),
    "event": "JSON",
    "flagged": "VARCHAR[]",
    "observed": "MAP(VARCHAR,VARCHAR)",
}
CONTEXT = {
    **dict.fromkeys(("kind", "name", "owner", "team", "host", "ip", "role", "service"), "VARCHAR"),
    "depends_on": "VARCHAR[]",
    "hosts": "VARCHAR[]",
    "time": "TIMESTAMP",
    "summary": "VARCHAR",
    "author": "VARCHAR",
}


def connect() -> duckdb.DuckDBPyConnection:
    """Open an empty DuckDB database in memory, set to UTC and at most eight threads."""
    db = duckdb.connect()
    db.execute("SET threads = ?", [min(os.cpu_count() or 1, 8)])
    db.execute("SET TimeZone='UTC'")
    return db


def component(name: str) -> str:
    """Return the name if it is safe as the name of one file or folder.

    Raise ValueError if it is not.
    """
    if (
        not name
        or name in (".", "..")
        or any(c in name for c in "/\\:*?[]\0")
        or name.endswith((" ", "."))
    ):
        raise ValueError(
            f"{name!a} cannot name a file or folder in the store. Use a name without slashes, "
            "colons, wildcards or a final dot or space."
        )
    return name


def relative(root: Path, name: str) -> Path:
    """Return the name as a path inside the store.

    Raise ValueError if it leads outside.
    """
    path = Path(name)
    if path.anchor or ".." in path.parts or not (root / path).resolve().is_relative_to(root):
        raise ValueError(
            f"{name!a} is not a valid path within the store. Use a name that stage() returned."
        )
    return path
