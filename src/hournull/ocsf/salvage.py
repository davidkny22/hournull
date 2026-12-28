# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Preserve invalid mapped values before validating the remaining event."""

import json
from collections.abc import Collection, Iterator, Mapping
from dataclasses import replace
from typing import Any

from .schema import Attribute, Definition, get_class, objects, profiles
from .validation import Problem, scalar_error, validate


def _invalid(field: Attribute, value: Any, path: str, source: str) -> Iterator[tuple[str, str]]:
    if field.is_array:
        if not isinstance(value, list):
            yield path, source
            return
        element = replace(field, is_array=False)
        for index, item in enumerate(value):
            yield from _invalid(element, item, f"{path}.{index}", f"{source}.{index}")
    elif scalar_error(field, value):
        yield path, source
    elif field.object_type:
        attributes = objects[field.object_type].attributes
        for name, child in value.items():
            attr = attributes.get(name)
            if attr and child is not None:
                yield from _invalid(attr, child, f"{path}.{name}", f"{source}.{name}")


def _locate(event: dict[str, Any], path: str) -> tuple[Any, Any] | None:
    parent: Any = event
    parts = path.split(".")
    for pos, part in enumerate(parts):
        key: str | int = part
        if isinstance(parent, list) and part.isascii() and part.isdecimal():
            key = int(part)
            if key >= len(parent):
                return None
        elif not isinstance(parent, dict) or part not in parent:
            return None
        if pos == len(parts) - 1:
            return parent, key
        parent = parent[key]
    return None


type _Removals = dict[int, tuple[list[Any], set[int]]]


def _incomplete(
    node: Definition,
    data: dict[str, Any],
    active: set[str],
    removals: _Removals,
    prefix: str = "",
) -> Iterator[tuple[str, list[Any], int]]:
    for name, value in data.items():
        field = node.attributes.get(name)
        if not field or not field.object_type:
            continue
        child = objects[field.object_type]
        path = prefix + name
        if field.is_array and isinstance(value, list):
            for index, item in enumerate(value):
                element = f"{path}.{index}"
                if not isinstance(item, dict) or (
                    id(value) in removals and index in removals[id(value)][1]
                ):
                    continue
                if any(
                    item.get(key) is None and (not guards or not guards.isdisjoint(active))
                    for key, guards in child.required
                ):
                    yield element, value, index
                else:
                    yield from _incomplete(child, item, active, removals, element + ".")
        elif not field.is_array and isinstance(value, dict):
            yield from _incomplete(child, value, active, removals, path + ".")


type _Path = tuple[str, ...]


def _fields(
    path: _Path,
    value: Any,
    sources: Mapping[_Path, str],
    pending: set[_Path],
    ancestors: set[_Path],
) -> Iterator[tuple[str, Any]]:
    """Yield the remaining fields with their original source names."""
    if path in pending:
        return
    parent = path
    while parent and parent not in sources:
        parent = parent[:-1]
    # Keep a whole object intact unless a child was already preserved.
    if isinstance(value, dict | list) and value and (not parent or path in ancestors):
        entries = value.items() if isinstance(value, dict) else enumerate(value)
        for key, child in entries:
            yield from _fields((*path, str(key)), child, sources, pending, ancestors)
        return
    if parent:
        yield ".".join((sources[parent], *path[len(parent) :])), value
    else:
        yield ".".join(path), value


def salvage(
    event: dict[str, Any],
    sources: Mapping[str, str],
    *,
    failed: Collection[str] = (),
    removed: list[str] | None = None,
) -> list[Problem]:
    """Move invalid values and incomplete array elements to unmapped, and return the problems left.

    sources gives the source name of each mapped path. failed holds the paths, other than time,
    whose transform failed. removed receives the paths of the array elements that were taken out.
    """
    uid = event.get("class_uid")
    cls = get_class(uid) if type(uid) is int else None
    if cls is None:
        return validate(event)
    unmapped = event.get("unmapped")
    if unmapped is not None and not isinstance(unmapped, dict):
        return validate(event)
    index = 1
    # Keep the list alive with its identity until every original index has been used.
    removals: _Removals = {}

    def remove(array: list[Any], offset: int, path: str) -> None:
        removals.setdefault(id(array), (array, set()))[1].add(offset)
        if removed is not None:
            removed.append(path)

    invalid: list[tuple[str, str]] = []
    for path, source in sources.items():
        field = cls.lookup(path)
        location = _locate(event, path)
        if not field or not location or path == "unmapped":
            continue
        parent, key = location
        value = parent[key]
        if path in failed:
            invalid.append((path, source))
        elif value is not None:
            invalid.extend(_invalid(field, value, path, source))

    def preserve(source: str, value: Any) -> None:
        nonlocal index, unmapped
        if isinstance(value, dict | list):
            value = json.dumps(value, separators=(",", ":"))
        if unmapped is None:
            unmapped = event["unmapped"] = {}
        while f"f{index}" in unmapped:
            index += 1
        unmapped[f"f{index}"] = {"name": source, "value": value}

    moved: set[_Path] = set()
    for path, source in invalid:
        location = _locate(event, path)
        if location is None:
            continue
        parent, key = location
        preserve(source, parent[key])
        while isinstance(parent, dict):
            del parent[key]
            if parent or parent is event:
                break
            path = path.rpartition(".")[0]
            location = _locate(event, path)
            if location is None:
                break
            parent, key = location
        else:
            remove(parent, key, path)
            moved.add(tuple(path.split(".")))

    metadata = event.get("metadata")
    names = metadata.get("profiles") if isinstance(metadata, dict) else None
    active = (
        {n for n in names if isinstance(n, str) and n in profiles}
        if isinstance(names, list)
        else set()
    )
    incomplete = list(_incomplete(cls, event, active, removals))
    if incomplete:
        # Only schema paths can be split on dots. A key from the log is one part.
        ancestors = {path[:i] for path in moved for i in range(1, len(path))}
        mapped = {tuple(path.split(".")): name for path, name in sources.items()}
        for path, array, offset in incomplete:
            prefix = tuple(path.split("."))
            for name, value in array[offset].items():
                for source, child in _fields((*prefix, name), value, mapped, moved, ancestors):
                    preserve(source, child)
            remove(array, offset, path)
    for array, offsets in removals.values():
        array[:] = [value for i, value in enumerate(array) if i not in offsets]
    return validate(event)
