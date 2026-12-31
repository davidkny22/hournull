# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build scoped DuckDB views over the selected immutable files."""

import logging
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from tempfile import gettempdir
from threading import Lock
from time import monotonic
from uuid import uuid4

import duckdb

from hournull.config.schema import Scope

from .catalog import Part, snapshot_files, summarize
from .contract import REFERENCE_SECONDS, QueryResult, StoreSchema, TypedQuery, ValidatedSQL
from .database import Database
from .evidence import exists
from .layout import component
from .open_fields import parent
from .other import describe, lookup
from .queries import events
from .spill import claim
from .sql_cells import needs_envelope
from .watchdog import call_deadline as call_deadline
from .watchdog import check_deadline, watchdog


def _warn_of_empty_datasets(name: str, scope: Scope, files: list[Part]) -> None:
    """Log a warning for each dataset that a scope names and in which it can read no logs.

    A scope that names `*` can read every dataset and gets none.
    """
    if "*" in scope.datasets:
        return
    # Context has no class. It makes a dataset visible, but it is not a log.
    for dataset in sorted(set(scope.datasets) - {part.dataset for part in files if part.cls}):
        logging.getLogger(__name__).warning(
            "Scope %s names the dataset %a, but the store has no logs in it that this scope can "
            "read. Check scopes.%s.datasets and scopes.%s.classes, or import the logs.",
            name,
            dataset,
            name,
            name,
        )


class Reader:
    """Read the built-in store through a separate database for each scope."""

    def __init__(self, root: Path, variant: str, snapshot: Path | None):
        self._root = root
        # On clean logs, a missing file matters only to the scopes that read it.
        self._fixed = snapshot_files(root, variant, snapshot, whole=variant != "clean")
        self._databases: dict[Scope, Database] = {}
        self._named: dict[int, Database] | None = None
        self._lock = Lock()

    def start(self, scopes: Mapping[str, Scope], spill: Path, config: Path) -> None:
        """Open a locked database for each named scope, and accept only these scopes from then on.

        Log a warning for each dataset that a scope names and in which it can read no logs. When the
        system does not let hournull list a folder or open a file of a scope, only the calls of that
        scope fail, until it does. Raise its error if that holds for every scope, or if the server
        reads a fixed list of files, as with a snapshot or a poisoned variant. Raise PermissionError
        if a store file can be written, and ValueError if a spill folder is a link or is shared.
        """
        named = {}
        unread: list[OSError] = []
        folders: set[Path] = set()
        spill.mkdir(parents=True, exist_ok=True)
        owner, self._claim = claim(spill)
        for name, scope in scopes.items():
            folder = spill / component(name)
            folder.mkdir(exist_ok=True)
            if folder.resolve(strict=True) != folder or folder in folders:
                raise ValueError(
                    f"The spill folder {str(folder)!a} is a link or serves two scopes. "
                    "Give each scope its own folder under server.spill_dir."
                )
            folders.add(folder)
            database = Database(self._root, self._fixed, scope, folder / owner, config)
            try:
                with database.call() as (_, files):
                    _warn_of_empty_datasets(name, scope, files)
            except OSError as exc:
                # An error without a number is hournull's own, such as the one on writable files.
                if self._fixed is not None or exc.errno is None:
                    raise
                unread.append(exc)
                logging.getLogger(__name__).warning(
                    "hournull could not read %a. Calls with the scope %s fail until it can.",
                    str(exc.filename),
                    name,
                )
            named[id(scope)] = database
        if unread and len(unread) == len(named):
            raise unread[0]
        self._named = named

    def _database(self, scope: Scope) -> Database:
        if self._named is not None:
            if id(scope) not in self._named:
                raise PermissionError("Use the named scope from the server configuration.")
            return self._named[id(scope)]
        with self._lock:
            if scope not in self._databases:
                folder = Path(gettempdir()) / f"hournull-{uuid4()}"
                self._databases[scope] = Database(self._root, self._fixed, scope, folder, None)
            return self._databases[scope]

    @contextmanager
    def _instance(self, scope: Scope) -> Iterator[tuple[duckdb.DuckDBPyConnection, list[Part]]]:
        deadline = call_deadline.get() or monotonic() + scope.max_seconds
        with self._database(scope).call() as (db, files), watchdog(db, deadline):
            yield db, files

    def schema(self, scope: Scope) -> StoreSchema:
        """Return the datasets, classes, fields and times that the scope can see."""
        with self._instance(scope) as (_, files):
            return summarize(files)

    def run(self, q: TypedQuery, scope: Scope) -> QueryResult:
        """Run a query within the scope and return its rows.

        Raise ValueError if it names something the scope cannot see and TimeoutError after
        max_seconds.
        """
        with self._instance(scope) as (db, files):
            schema = summarize(files)
            if set(q.classes or ()) - set(schema.classes) or set(q.datasets or ()) - set(
                schema.datasets
            ):
                raise ValueError("Unknown class or dataset.")
            if q.tool == "describe_store":
                return describe(summarize(files, q.classes))
            if q.tool == "lookup_context":
                return lookup(db, q, scope.max_rows)
            if q.fields or q.tool == "read_untrusted":
                names = {key for group in schema.fields.values() for key in group}
                for path in q.fields or (q.field,):
                    check_deadline()
                    normalized = ".".join("0" if p.isdecimal() else p for p in path.split("."))
                    if parent(normalized) not in names:
                        raise ValueError("Unknown event field.")
            return events(db, q, scope.max_rows)

    def value_exists(self, value: str, answer_type: str, datasets: list[str]) -> bool:
        """Return whether the value occurs in the events or context of the datasets."""
        scope = Scope(datasets=tuple(datasets), classes=("*",), max_seconds=REFERENCE_SECONDS)
        with self._instance(scope) as (db, _):
            return exists(db, value, answer_type)

    def run_sql(self, sql: ValidatedSQL, scope: Scope) -> QueryResult:
        """Run a checked SQL query within the scope and return its rows.

        Raise PermissionError if the scope does not allow SQL, ValueError if this is not one SELECT
        and TimeoutError after max_seconds.
        """
        if not scope.sql:
            raise PermissionError("SQL is disabled for this scope.")
        with self._instance(scope) as (db, _):
            statements = db.extract_statements(sql)
            if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
                raise ValueError("A read query is required.")
            result = db.execute(sql)
            keys = [item[0] for item in result.description]
            data = result.fetchmany(scope.max_rows + 1)
            rows = [dict(zip(keys, row, strict=True)) for row in data[: scope.max_rows]]
            flags = [frozenset(k for k, v in row.items() if needs_envelope(v)) for row in rows]
            return QueryResult(rows, None, len(data) > scope.max_rows, flags)
