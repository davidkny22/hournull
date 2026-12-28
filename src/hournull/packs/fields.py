# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Resolve source paths without treating literal dots in keys as nesting."""

import json
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from hournull.intake import ExportInfo

from .entries import PLACEHOLDER
from .model import Data, Entry

type PathParts = tuple[str, ...]
MISSING = object()
_encoder = json.JSONEncoder(separators=(",", ":"), ensure_ascii=False)


@lru_cache
def parts_of(path: str) -> PathParts:
    """Return the parts of a dotted path."""
    return tuple(path.split("."))


def text(value: Any) -> str:
    """Return a string unchanged and any other value as compact JSON."""
    if isinstance(value, str):
        return value
    if type(value) is int:
        return str(value)
    return _encoder.encode(value)


def lookup(data: Any, parts: PathParts) -> Any:
    """Return the value at a path in nested objects and lists, or MISSING."""
    for key in parts:
        if isinstance(data, dict):
            data = data.get(key, MISSING)
        elif isinstance(data, list) and key.isascii() and key.isdecimal():
            number = key.lstrip("0") or "0"
            if len(number) > len(str(len(data))) or int(number) >= len(data):
                return MISSING
            data = data[int(number)]
        else:
            return MISSING
    return data


@dataclass
class Fields:
    """The fields of one source record, and which of them were read.

    When flat is true, a dot in a name is part of the name.
    """

    data: Data
    export: ExportInfo | None
    flat: bool = False
    read: set[PathParts] = field(default_factory=set)

    def get(self, name: str, *, consume: bool = False) -> Any:
        """Return a field, or MISSING.

        The names export.time, export.host and export.source read the export instead of the record.
        consume marks the field as read, which keeps it out of unmapped.
        """
        if name == "export.time":
            return self.export.time if self.export else MISSING
        if name == "export.host":
            return self.export.host if self.export else MISSING
        if name == "export.source":
            return self.export.source if self.export else MISSING
        if self.flat or "." not in name:
            value = self.data.get(name, MISSING)
            if consume and value is not MISSING:
                self.read.add((name,))
            return value
        parts = parts_of(name)
        parent = self.data.get(parts[0], MISSING)
        if parent is MISSING:
            return MISSING
        if len(parts) == 2 and isinstance(parent, dict):
            value = parent.get(parts[1], MISSING)
        elif len(parts) == 2 and parts[1] == "0" and isinstance(parent, list):
            value = parent[0] if parent else MISSING
        else:
            value = lookup(parent, parts[1:])
        if consume and value is not MISSING:
            self.read.add(parts)
        return value

    def source(self, entry: Entry, *, consume: bool = True) -> Any:
        """Return the value that an entry starts from, or None when a field is missing."""
        if entry.kind == "value":
            return entry.argument
        if entry.kind == "from":
            value = self.get(entry.argument, consume=consume)
            return None if value is MISSING else value
        values = {
            name: self.get(name, consume=consume) for name in PLACEHOLDER.findall(entry.argument)
        }
        if any(v is MISSING or v is None for v in values.values()):
            return None
        return PLACEHOLDER.sub(lambda m: text(values[m[1]]), entry.argument)

    def unmapped(self) -> Data:
        """Return every field that was not read, as numbered pairs of name and value."""
        parents = {path[:i] for path in self.read for i in range(1, len(path))}
        result: Data = {}
        self._remaining(self.data, (), parents, result)
        return result

    def _remaining(
        self, data: Any, prefix: PathParts, parents: set[PathParts], result: Data
    ) -> None:
        # A recursive local function would retain the source record until cyclic collection.
        items = data.items() if isinstance(data, dict) else enumerate(data)
        for key, value in items:
            name = str(key)
            path = (*prefix, name) if prefix else (name,)
            if path in self.read:
                continue
            if isinstance(value, (dict, list)):
                if value and path in parents:
                    self._remaining(value, path, parents, result)
                    continue
                value = text(value)
            result[f"f{len(result) + 1}"] = {
                "name": ".".join(path) if prefix else name,
                "value": value,
            }


def put(event: Data, path: str, value: Any) -> None:
    """Set the value at a path in an event, and create the objects and lists on the way."""
    node: Any = event
    if "." not in path:
        event[path] = value
        return
    parts = parts_of(path)
    if len(parts) == 2 and not parts[1].isdecimal():
        event.setdefault(parts[0], {})[parts[1]] = value
        return
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        child = value if last else ([] if parts[i + 1].isdecimal() else {})
        if isinstance(node, list):
            index = int(part)
            if index >= len(node):
                node.extend([None] * (index + 1 - len(node)))
            if last or node[index] is None:
                node[index] = child
            node = node[index]
        else:
            if last:
                node[part] = value
            node = node.setdefault(part, child)
