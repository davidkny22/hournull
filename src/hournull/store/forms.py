# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Convert values to the form that the indexed columns store, and list an event's paths."""

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from hournull.packs.loading import COLUMNS
from hournull.packs.observables import canonical

from .open_fields import OPAQUE

OBSERVABLES = tuple(COLUMNS)
INDEXED = ("time", "class_uid", "activity_id", *OBSERVABLES)


def stored_form(column: str, value: str | None) -> str | None:
    """Return a value in the form its indexed column stores, or None if it does not fit.

    Raise ValueError if the column is unknown.
    """
    if not isinstance(value, str):
        return None
    if column not in OBSERVABLES:
        raise ValueError("Unknown observable column.")
    return canonical(COLUMNS[column], value)


def iso(value: datetime) -> str:
    """Return a UTC time as ISO 8601 text with microseconds."""
    return value.replace(tzinfo=UTC).isoformat(timespec="microseconds")


def covered(path: str, flags: tuple[str, ...] | list[str]) -> bool:
    """Return whether a flag names the path or an object that contains it."""
    return any(path == flag or path.startswith(flag + ".") for flag in flags)


def paths(value: Any, prefix: str = "") -> Iterable[tuple[str, Any]]:
    """Yield each dotted path in a value together with what it holds.

    Do not look inside objects whose keys come from the log.
    """
    if prefix:
        yield prefix, value
    if isinstance(value, dict) and prefix.split(".")[-1] not in OPAQUE:
        for key, child in value.items():
            yield from paths(child, f"{prefix}.{key}" if prefix else key)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from paths(item, f"{prefix}.{index}")
