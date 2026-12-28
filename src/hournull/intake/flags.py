# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Combine pack flags with protections that apply to every validated event."""

import re
from collections.abc import Iterator
from functools import lru_cache
from typing import Any

from hournull.ocsf.schema import EventClass, get_class, patterns
from hournull.packs import ConvertedEvent
from hournull.packs.entries import PLACEHOLDER
from hournull.packs.fields import lookup, parts_of, put, text
from hournull.packs.observables import canonical
from hournull.packs.times import iso8601
from hournull.store.open_fields import OPAQUE, roots

_EXPORT = {"export.source", "export.host"}


_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")


def _fixed(value: str) -> bool:
    if value.casefold() in ("true", "false") or _NUMBER.fullmatch(value):
        return True
    if _UUID.fullmatch(value) or (
        value.startswith("{") and value.endswith("}") and _UUID.fullmatch(value[1:-1])
    ):
        return True
    if ("." in value or ":" in value) and canonical("ip", value) is not None:
        return True
    try:
        iso8601(value)
    except ValueError:
        return False
    return True


def _expand(event: dict[str, Any], path: str) -> Iterator[str]:
    prefix, _, rest = path.partition("*")
    array = lookup(event, parts_of(prefix[:-1]))
    if isinstance(array, list):
        for index in range(len(array)):
            target = f"{prefix}{index}{rest}"
            if "*" in rest:
                yield from _expand(event, target)
            else:
                yield target


@lru_cache
def _wildcards(paths: tuple[str, ...]) -> bool:
    return any("*" in path for path in paths)


def _paths(event: dict[str, Any], paths: tuple[str, ...]) -> tuple[str, ...]:
    if not _wildcards(paths):
        return paths
    return tuple(p for path in paths for p in (_expand(event, path) if "*" in path else (path,)))


def filled_text(event: dict[str, Any]) -> tuple[str, ...]:
    """Return the paths of the metadata text that is missing and that intake will fill in."""
    metadata = event.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    product = metadata.get("product")
    paths = ["metadata." + k for k in ("version", "profiles") if metadata.get(k) is None]
    if not isinstance(product, dict) or product.get("name") is None:
        paths.append("metadata.product.name")
    return tuple(paths)


@lru_cache
def _text_rule(uid: int, path: str) -> tuple[re.Pattern[str] | None, bool]:
    """Return the pattern and address status, or raise ValueError for an unknown attribute."""
    schema = get_class(uid)
    attr = schema.lookup(path) if schema else None
    if attr is None:
        raise ValueError("The text has no OCSF attribute.")
    return patterns.get(attr.type), attr.type == "ip_t"


def _covered(path: str, named: set[str]) -> bool:
    while path:
        if path in named:
            return True
        path = path.rpartition(".")[0]
    return False


def _scan(
    schema: EventClass,
    data: dict[str, Any] | list[Any],
    flags: dict[str, None],
    mandatory: list[str],
    omitted: list[str],
    named: set[str],
    prefix: str = "",
) -> None:
    fields = data.items() if isinstance(data, dict) else enumerate(data)
    for key, value in fields:
        if type(value) in (int, float, bool) or value is None:
            continue
        path = prefix + str(key)
        if key in OPAQUE:
            flags[path] = None
        elif isinstance(value, str):
            pattern, address = _text_rule(schema.uid, path)
            if pattern and (not pattern.fullmatch(value) or (address and "%" in value)):
                mandatory.append(path)
            elif not address and not _covered(path, named):
                if path == "activity_name" and value.casefold() in schema.activities:
                    continue
                if not _fixed(value):
                    omitted.append(path)
        else:
            _scan(schema, value, flags, mandatory, omitted, named, path + ".")


def encode_json_fields(item: ConvertedEvent) -> None:
    """Replace each object or list in a JSON attribute with its JSON text, in place."""
    schema = get_class(item.class_name)
    if not schema:
        return
    for path in roots(item.event):
        value = lookup(item.event, parts_of(path))
        if isinstance(value, dict | list):
            attr = schema.lookup(path)
            if attr and attr.type == "json_t":
                put(item.event, path, text(value))


def reindex(item: ConvertedEvent, removed: list[str]) -> None:
    """Correct the paths of an event, in place, after elements were removed from its arrays.

    The removed paths must all have the same depth. A path to a removed element is dropped.
    """

    # Each table ends at the last removal. Paths beyond it shift by the total.
    offsets: dict[str, set[int]] = {}
    for path in removed:
        prefix, _, number = path.rpartition(".")
        offsets.setdefault(prefix, set()).add(int(number))
    shifts: dict[str, list[int]] = {}
    for prefix, deleted in offsets.items():
        counts = [0]
        for index in range(max(deleted) + 1):
            counts.append(counts[-1] + (index in deleted))
        shifts[prefix] = counts

    def shift(path: str) -> str | None:
        parts = path.split(".")
        for i, part in enumerate(parts):
            if not part.isdecimal():
                continue
            prefix = ".".join(parts[:i])
            counts = shifts.get(prefix)
            if counts is None:
                continue
            index = int(part)
            if index in offsets[prefix]:
                return None
            parts[i] = str(index - counts[min(index, len(counts) - 1)])
        return ".".join(parts)

    item.flagged = tuple(p for path in item.flagged if (p := shift(path)))
    item.trusted = tuple(p for path in item.trusted if (p := shift(path)))
    item.observed = {k: p for k, path in item.observed.items() if (p := shift(path))}
    item.sources = {p: v for path, v in item.sources.items() if (p := shift(path))}


def flagged(item: ConvertedEvent, filled: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Return the paths of the text in a validated event that an attacker could have written.

    The paths that the pack flags come first. filled holds the paths that intake filled in. Raise
    ValueError for an unknown class.
    """
    event = item.event
    schema = get_class(event["class_uid"])
    if schema is None:
        raise ValueError("The event class is unknown.")
    explicit = _paths(event, item.flagged)
    flags = dict.fromkeys(explicit)
    mandatory: list[str] = []
    omitted: list[str] = []
    named = set(explicit + _paths(event, item.trusted) + filled)
    _scan(schema, event, flags, mandatory, omitted, named)
    for path in mandatory:
        flags[path] = None
    for path, source in item.sources.items():
        if source in _EXPORT or (
            "{" in source and not _EXPORT.isdisjoint(PLACEHOLDER.findall(source))
        ):
            target = "metadata.original_time" if path == "time" else path
            if not isinstance(lookup(event, parts_of(target)), int | float):
                flags[target] = None
    for path in omitted:
        flags[path] = None
    if not item.passthrough or "unmapped" in flags:
        flags.pop("unmapped", None)
        flags["unmapped"] = None
    return tuple(flags)
