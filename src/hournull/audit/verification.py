# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check a fixed prefix of the audit log while writers continue."""

import errno
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from hournull import ocsf
from hournull.shared_files import retry_permission
from hournull.store.contract import Row
from hournull.store.locks import exclusive

from .chain import fingerprint, link
from .journal import daily


@dataclass
class Summary:
    """Hold what `verify` found.

    `last_time` is in Unix milliseconds. `unfinished` is the file whose last line is incomplete.
    """

    count: int = 0
    last_time: int | None = None
    last_fingerprint: str | None = None
    unfinished: Path | None = None
    missing_chain_uid: bool = False


class BrokenChain(Exception):
    """Identify the first record that fails verification."""


def _value(fp: Any) -> str:
    if fp is None:
        return "none"
    value = fp.get("value") if isinstance(fp, dict) else None
    return value if isinstance(value, str) and re.fullmatch("[0-9a-fA-F]{64}", value) else "invalid"


def _unique(pairs: list[tuple[str, Any]]) -> Row:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("An attribute occurs twice.")
    return data


def _check(line: bytes, previous: Row | None, chain: str | None) -> Row:
    """Return the event on a line. Raise BrokenChain if it fails a check."""
    record: Row = json.loads(line.decode(), object_pairs_hook=_unique)
    (entry,) = record["attestation_list"]
    expected = fingerprint(record)
    found = entry.get("fingerprint")
    if expected != found:
        raise BrokenChain(
            "The event does not match its fingerprint. "
            f"Expected fingerprint {_value(expected)}. Found {_value(found)}."
        )
    if entry.get("prev_event") != previous or ("prev_event" in entry) != (previous is not None):
        before = previous and previous["fingerprint"]
        actual = entry.get("prev_event")
        after = actual.get("fingerprint") if isinstance(actual, dict) else None
        raise BrokenChain(
            "The link to the previous event is wrong. "
            f"Expected fingerprint {_value(before)}. Found {_value(after)}."
        )
    install_id = entry.get("chain_uid")
    if install_id is None or (chain is not None and install_id != chain) or ocsf.validate(record):
        raise BrokenChain(
            "The installation ID differs from the one in this log, or an event field is invalid. "
            "Expected the ID of this log and valid OCSF fields. "
            "Found a missing or different ID, or an invalid field."
        )
    return record


def verify(root: Path) -> Summary:
    """Check every event in an audit folder and return a summary.

    Leave out events that are added after the check starts. Raise BrokenChain at the first event
    that fails and FileNotFoundError if the folder does not exist.
    """
    if not root.is_dir():
        raise FileNotFoundError("The audit folder does not exist. Check --dir or server.audit_dir.")
    try:
        with exclusive(root / "audit.lock", wait=True):
            files = [(p, retry_permission(p.stat).st_size) for p in daily(root)]
    except OSError as exc:
        if not isinstance(exc, PermissionError) and exc.errno not in (
            errno.EACCES,
            errno.EPERM,
            errno.EROFS,
        ):
            raise
        files = [(p, retry_permission(p.stat).st_size) for p in daily(root)]
    result = Summary()
    uid = root / "chain_uid"
    chain = (
        retry_permission(uid.read_bytes).strip().decode("ascii", "replace")
        if uid.exists()
        else None
    )
    result.missing_chain_uid = chain is None
    previous = None
    for path, remaining in files:

        def open_file(current: Path = path) -> BinaryIO:
            return current.open("rb")

        with retry_permission(open_file) as stream:
            number = 0
            while remaining:
                number += 1
                line = stream.readline(remaining)
                remaining -= len(line)
                location = f"{path.name}, line {number}."
                if not line.endswith(b"\n"):
                    if path == files[-1][0]:
                        result.unfinished = path
                        break
                    raise BrokenChain(
                        f"{location} The line is unfinished, but a later audit file exists. "
                        "Compare the file with a backup."
                    )
                try:
                    record = _check(line, previous, chain)
                    if chain is None:
                        chain = record["attestation_list"][0]["chain_uid"]
                    previous = link(record)
                except BrokenChain as exc:
                    raise BrokenChain(f"{location} {exc} Compare the file with a backup.") from None
                except (
                    KeyError,
                    IndexError,
                    ValueError,
                    TypeError,
                    AttributeError,
                    RecursionError,
                ):
                    raise BrokenChain(
                        f"{location} Expected an audit event with a fingerprint. "
                        "Found an invalid record. Compare the file with a backup."
                    ) from None
                result.count += 1
                result.last_time = record["time"]
                result.last_fingerprint = previous["fingerprint"]["value"]
    return result
