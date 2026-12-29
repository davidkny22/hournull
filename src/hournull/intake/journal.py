# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Serialize publication and replay the last durable commit under the same lock."""

import json
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict
from pathlib import Path
from typing import Any, BinaryIO

from hournull import durability
from hournull.config import ConfigError
from hournull.shared_files import exists, retry_permission
from hournull.store import DuckDBBackend
from hournull.store.contract import Backend
from hournull.store.layout import component
from hournull.store.locks import exclusive
from hournull.store.writer import _discard, _sync_directory

from .contents import Identity

type Record = dict[str, Any]


def discard(root: Path, backend: Backend, staged: list[str]) -> None:
    """Remove staged files of the built-in store. Do nothing for another backend."""
    if isinstance(backend, DuckDBBackend):
        for name in staged:
            try:
                _discard(root / name)
            except OSError:
                # Maintenance can remove abandoned parts on a later pass.
                continue


class BackendMismatch(ConfigError):
    """The journal belongs to another store."""


def _recover(root: Path, backend: Backend) -> list[Record]:
    path = root / "_ingested.jsonl"
    records: list[Record] = []
    if exists(path):
        with retry_permission(lambda: path.open("r+b")) as stream:
            start = 0
            for line in stream:
                if not line.endswith(b"\n"):
                    stream.truncate(start)
                    stream.flush()
                    durability.sync(stream.fileno())
                    break
                records.append(json.loads(line))
                start += len(line)
            # A writer can die between the final newline and its durability barrier.
            if records:
                durability.sync(stream.fileno())
                _sync_directory(root)
        if records:
            previous = records[-1].get("backend", "duckdb")
            if previous != backend.name:
                raise BackendMismatch(
                    f"The journal belongs to backend {previous!a}, but store.backend is "
                    f"{backend.name!a}. Give each store its own store.path."
                )
            finish(root, backend, records[-1])
    return records


def finish(root: Path, backend: Backend, record: Record) -> None:
    """Publish the files that a journal record names. Repeating this is safe."""
    if "source" in record:
        from .opensearch.ledger import replay

        replay(root, record)
    backend.publish(record["staged"])


class RecoveryError(OSError):
    """The journal lock could not be taken, or the recovery of the last commit failed."""


@contextmanager
def journal_lock(root: Path, backend: Backend) -> Iterator[list[Record]]:
    """Hold the journal lock, recover any interrupted publication and give the journal records.

    Raise BackendMismatch when the journal belongs to another store, and RecoveryError when the
    lock or the recovery fails.
    """
    ready = False
    try:
        with exclusive(root / "_ingested.lock", wait=True):
            records = _recover(root, backend)
            ready = True
            yield records
    except BackendMismatch:
        raise
    except Exception as exc:
        if ready:
            raise
        raise RecoveryError(
            "The journal could not be opened or recovered. Check the access rights of store.path, "
            "then try again."
        ) from exc


@contextmanager
def maintenance_lock(root: Path) -> Iterator[None]:
    """Hold the lock that keeps maintenance out. Raise Busy when another process holds it.

    Take it before the journal lock and keep it while reading a snapshot.
    """
    with exclusive(root / "_maintenance.lock"):
        yield


@contextmanager
def source_lock(root: Path, name: str) -> Iterator[None]:
    """Hold the lock of an OpenSearch source. Raise Busy when another process holds it."""
    with exclusive(root / "_sources" / (component(name) + ".lock")):
        yield


def identities(records: list[Record], dataset: str) -> set[Identity]:
    """Return the files that the journal records for a dataset."""
    return {
        Identity(**file)
        for record in records
        if record["dataset"] == dataset
        for file in record.get("files", [])
    }


def _write(stream: BinaryIO, data: bytes) -> None:
    if stream.write(data) != len(data):
        raise OSError("The journal write was incomplete.")
    stream.flush()
    durability.sync(stream.fileno())


class PendingPublication(Exception):
    """The journal may name the staged files, so keep them for recovery.

    recorded is true when the journal holds the record, false when it does not and None when
    nobody can tell.
    """

    def __init__(self, recorded: bool | None = True):
        self.recorded = recorded


def _recorded(path: Path, start: int, data: bytes) -> bool | None:
    try:
        if not exists(path):
            return False
        with path.open("rb") as stream:
            stream.seek(start)
            return stream.read() == data
    except OSError:
        return None


def append(root: Path, record: Record) -> None:
    """Append one record durably. The caller holds the journal lock.

    A failed append is undone and its error raised. Raise PendingPublication when it could not be
    undone or the file could not be closed. The caller must then keep the staged files.
    """
    data = json.dumps(record, separators=(",", ":")).encode() + b"\n"
    path = root / "_ingested.jsonl"
    stream = retry_permission(lambda: path.open("a+b", buffering=0))
    start = stream.tell()
    try:
        _append(root, path, stream, data, start)
    except BaseException:
        with suppress(OSError):
            stream.close()
        raise
    try:
        stream.close()
    except OSError as exc:
        raise PendingPublication from exc


def _append(root: Path, path: Path, stream: BinaryIO, data: bytes, start: int) -> None:
    try:
        _write(stream, data)
        _sync_directory(root)
    except BaseException:
        try:
            stream.truncate(start)
            durability.sync(stream.fileno())
            if not start:
                stream.close()
                retry_permission(path.unlink, write=True)
                _sync_directory(root)
        except BaseException as exc:
            raise PendingPublication(_recorded(path, start, data)) from exc
        raise


def require_staged(root: Path, staged: list[str]) -> None:
    """Raise FileNotFoundError when a staged file is missing."""
    for name in staged:
        if not (root / name).is_file():
            raise FileNotFoundError("A staged file is missing.")


def publish(
    root: Path, backend: Backend, dataset: str, files: list[Identity], staged: list[str]
) -> None:
    """Record files in the journal, then publish their events. The caller holds the journal lock.

    Raise PendingPublication when the journal may hold the record. After any other error it does
    not.
    """
    if isinstance(backend, DuckDBBackend):
        require_staged(root, staged)
    append(
        root,
        {
            "backend": backend.name,
            "dataset": dataset,
            "files": [asdict(file) for file in files],
            "staged": staged,
        },
    )
    try:
        backend.publish(staged)
    except Exception as exc:
        raise PendingPublication from exc
