# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Select event fields while retaining the original array positions."""

import json
from typing import Any

from .contract import Markers, Row
from .forms import covered
from .open_fields import OPAQUE, roots
from .watchdog import check_deadline


def get(value: Any, path: str) -> Any:
    """Return the value at a dotted path, or None if there is none."""
    for segment in path.split("."):
        if isinstance(value, dict):
            value = value.get(segment)
        elif (
            isinstance(value, list)
            and segment.isascii()
            and segment.isdecimal()
            and int(segment) < len(value)
        ):
            value = value[int(segment)]
        else:
            return None
    return value


def _cut(value: Any, selection: list[list[str]]) -> Any:
    """Return only the selected paths of a value, with None in place of skipped array items."""
    if [] in selection:
        return value
    children: dict[str, list[list[str]]] = {}
    for head, *tail in selection:
        check_deadline()
        children.setdefault(head, []).append(tail)
    if isinstance(value, dict):
        return {k: _cut(value[k], v) for k, v in children.items() if k in value}
    if isinstance(value, list):
        items: list[Any] = []
        for i, item in enumerate(value):
            if str(i) in children:
                items.extend([None] * (i - len(items)))
                items.append(_cut(item, children[str(i)]))
        return items
    return None


def project(event: Row, fields: tuple[str, ...] | None, flags: list[str]) -> tuple[Row, Markers]:
    """Return the selected fields of an event and the paths of its flagged values.

    With `fields` as None, return the whole event.
    """
    flags = [*flags, *roots(event)]
    if fields is not None:
        selection = []
        for field in fields:
            check_deadline()
            selection.append(field.split("."))
        event = _cut(event, selection)
    return event, frozenset("event." + f for f in flags if get(event, f) is not None)


def untrusted(event: Row, flags: list[str], path: str, offset: int) -> Row:
    """Return a flagged string from `offset` on, with its full length.

    Raise ValueError if the path holds no flagged string or the offset is negative.
    """
    value = get(event, path)
    if isinstance(value, dict | list) and path.split(".")[-1] in OPAQUE:
        value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if not isinstance(value, str) or not covered(path, [*flags, *roots(event)]) or offset < 0:
        raise ValueError("The selection must name a flagged string and a nonnegative offset.")
    return {"value": value[offset:], "chars": len(value), "next_offset": None}
