# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Serialize daily appends and recover the last complete record."""

import json
import os
import re
from datetime import UTC, datetime
from io import DEFAULT_BUFFER_SIZE
from pathlib import Path
from typing import BinaryIO
from uuid import UUID, uuid4

from hournull import durability, ocsf
from hournull.shared_files import retry_permission
from hournull.store.contract import Row
from hournull.store.locks import exclusive
from hournull.store.writer import _sync_directory

from .chain import attest


def daily(root: Path) -> list[Path]:
    """Return the audit files in the folder, oldest first."""
    return sorted(
        p
        for p in root.iterdir()
        if re.fullmatch(r"audit-[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl", p.name)
    )


def _install(root: Path, previous: Row | None) -> str:
    """Return the ID of this log, and write it to chain_uid if that file is missing."""
    path = root / "chain_uid"
    if not path.exists():
        uid = uuid4() if previous is None else UUID(previous["attestation_list"][0]["chain_uid"])
        tmp = root / "chain_uid.tmp"
        with retry_permission(lambda: tmp.open("wb")) as stream:
            stream.write(str(uid).encode())
            stream.flush()
            durability.sync(stream.fileno())
        retry_permission(lambda: tmp.replace(path), write=True)
        _sync_directory(root)
    return str(UUID(retry_permission(path.read_bytes).decode().strip()))


def _boundary(stream: BinaryIO, end: int) -> int:
    """Find the end of the last complete line at or before end."""
    while end:
        start = max(0, end - DEFAULT_BUFFER_SIZE)
        stream.seek(start)
        index = stream.read(end - start).rfind(b"\n")
        if index >= 0:
            return start + index + 1
        end = start
    return 0


def _last(paths: list[Path]) -> Row | None:
    """Return the newest complete event, or None. Cut an unfinished line off the newest file."""
    for path in reversed(paths):

        def open_file(current: Path = path) -> BinaryIO:
            return current.open("r+b")

        with retry_permission(open_file) as stream:
            length = stream.seek(0, os.SEEK_END)
            end = _boundary(stream, length)
            if length != end:
                if path != paths[-1]:
                    raise ValueError(
                        f"{path.name} ends in an unfinished line, but a later audit file exists. "
                        "Compare the file with a backup before restoring the log."
                    )
                stream.truncate(end)
                durability.sync(stream.fileno())
            if end:
                stream.seek(_boundary(stream, end - 1))
                record: Row = json.loads(stream.readline())
                return record
    return None


def _write(stream: BinaryIO, data: bytes) -> None:
    if stream.write(data) != len(data):
        raise OSError("The audit write was incomplete. Check the free space for server.audit_dir.")
    durability.sync(stream.fileno())


def append(root: Path, record: Row) -> None:
    """Add an event to the newest audit file and link it to the event before it.

    Return once the event is on disk. If the write fails, remove what was written and raise the
    error. Raise ValueError if the event is invalid or an earlier file is unfinished.
    """
    with exclusive(root / "audit.lock", wait=True):
        paths = daily(root)
        today = root / f"audit-{datetime.now(UTC).date()}.jsonl"
        path = max(today, paths[-1]) if paths else today
        previous = _last(paths)
        chain = _install(root, previous)
        attest(record, chain, previous)
        if ocsf.validate(record):
            raise ValueError(
                "The audit event breaks the OCSF schema. Report this as an hournull bug."
            )
        data = json.dumps(record, separators=(",", ":"), allow_nan=False).encode() + b"\n"
        with retry_permission(lambda: path.open("a+b", buffering=0)) as stream:
            start = stream.tell()
            try:
                _write(stream, data)
                if not start:
                    _sync_directory(root)
            except BaseException:
                stream.truncate(start)
                durability.sync(stream.fileno())
                raise
