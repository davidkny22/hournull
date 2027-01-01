# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build and retain one locked database for a scope."""

import stat
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from threading import Lock

import duckdb

from hournull.config.schema import Scope
from hournull.shared_files import retry_permission

from .catalog import Part, parts, views
from .layout import connect


def _prove(db: duckdb.DuckDBPyConnection, config: Path) -> None:
    """Raise RuntimeError if the database can still read other files or install extensions."""
    for query, args, target in (
        ("SELECT * FROM read_csv(?)", [str(config)], "file"),
        ("INSTALL httpfs", [], "directory"),
    ):
        try:
            db.execute(query, args).fetchall()
        except duckdb.PermissionException as exc:
            message = str(exc).splitlines()[0]
            if message.startswith(
                f'Permission Error: Cannot access {target} "'
            ) and message.endswith('" - file system operations are disabled by configuration'):
                continue
            raise
        raise RuntimeError(
            "DuckDB did not block a file read or an extension installation. "
            "Install the DuckDB version in requirements.lock."
        )


@dataclass
class Instance:
    """Hold an open database, its files and the state of the store it was built from."""

    db: duckdb.DuckDBPyConnection
    files: list[Part]
    generation: bytes | None


class Database:
    """Keep one locked database for a scope, and build it again when the store changes."""

    def __init__(
        self,
        root: Path,
        fixed: tuple[Path, ...] | None,
        scope: Scope,
        spill: Path,
        config: Path | None,
    ):
        self.root = root
        self.fixed = fixed
        self.scope = scope
        # The start of a path. Each build adds a number, since a call can still use the last one.
        self.spill = spill
        self._builds = 0
        self.config = config
        self._lock = Lock()
        self._current: Instance | None = None
        self._tried = False

    def _build(self, generation: bytes | None) -> Instance:
        db = connect()
        try:
            files = parts(db, self.root, self.scope, self.fixed)
            self._check(files)
            views(db, files)
            # Each call opens a cursor. A session-local time zone would not reach it.
            db.execute("SET GLOBAL TimeZone='UTC'")
            db.execute("SET allowed_paths = ?", [[str(f.path) for f in files]])
            # DuckDB names its temporary files after the process ID, which two containers can share.
            self._builds += 1
            db.execute("SET temp_directory = ?", [f"{self.spill}-{self._builds}"])
            db.execute("SET memory_limit = ?", [self.scope.max_memory])
            db.execute("SET max_temp_directory_size = ?", [self.scope.max_spill])
            db.execute("SET enable_external_access=false")
            db.execute("SET autoinstall_known_extensions=false")
            db.execute("SET autoload_known_extensions=false")
            db.execute("SET lock_configuration=true")
            if self.config is not None:
                _prove(db, self.config)
            return Instance(db, files, generation)
        except BaseException:
            db.close()
            raise

    def _check(self, files: list[Part]) -> None:
        if self.config is not None and any(
            retry_permission(f.path.stat).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
            for f in files
        ):
            raise PermissionError("Make the store's part files read-only before serving.")

    def _generation(self) -> bytes | None:
        if self.fixed is not None:
            return None
        try:
            # Windows refuses this file while an import replaces it. Every call reads it, so wait
            # as long as a writer does. The first look, at the start of a server, has to say soon
            # that it cannot read the store.
            patient, self._tried = self._tried, True
            return retry_permission((self.root / "_generation").read_bytes, write=patient)
        except FileNotFoundError:
            return None

    @contextmanager
    def call(self) -> Iterator[tuple[duckdb.DuckDBPyConnection, list[Part]]]:
        """Yield a cursor on the current database and the files it reads.

        Raise PermissionError if one of the served files can be written.
        """
        with self._lock:
            generation = self._generation()
            if self._current is None or self._current.generation != generation:
                self._current = self._build(generation)
            else:
                self._check(self._current.files)
            # Keep the parent alive until the last cursor on this generation closes.
            instance = self._current
            cursor = instance.db.cursor()
        with cursor:
            yield cursor, instance.files
