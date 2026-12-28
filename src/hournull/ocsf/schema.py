# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Index the packaged OCSF definitions once for lookups and event validation."""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.resources import files
from types import MappingProxyType
from typing import Any


@dataclass(frozen=True, slots=True)
class Attribute:
    """The type of an OCSF attribute and the limits on its value."""

    type: str
    base: str
    is_array: bool
    object_type: str | None
    profiles: frozenset[str]
    required: bool
    enum: frozenset[int] | None
    bounds: tuple[int, int] | None
    max_len: int | None


@dataclass(frozen=True, slots=True)
class Definition:
    """The attributes of an OCSF object or class, with those that are required."""

    attributes: Mapping[str, Attribute]
    required: tuple[tuple[str, frozenset[str]], ...]
    constraints: tuple[tuple[str, tuple[str, ...]], ...]


@dataclass(frozen=True, slots=True)
class EventClass(Definition):
    """An OCSF event class. activities maps each caption, in case-folded form, to its number."""

    name: str
    uid: int
    category_uid: int
    activities: Mapping[str, int]

    def activity_id(self, caption: str) -> int:
        """Return the number of an activity caption, in any case. Raise KeyError when unknown."""
        return self.activities[caption.casefold()]

    def lookup(self, path: str) -> Attribute | None:
        """Return the attribute at a dotted path, or None. An index selects one array element."""
        node: Definition = self
        field = None
        for part in path.split("."):
            if field is not None:
                if field.is_array and part.isascii() and part.isdecimal():
                    from dataclasses import replace

                    field = replace(field, is_array=False)
                    continue
                if not field.object_type:
                    return None
                node = objects[field.object_type]
            field = node.attributes.get(part)
            if field is None:
                return None
        return field


def _attribute(raw: dict[str, Any], types: dict[str, Any]) -> Attribute:
    kind = raw["type"]
    rule = types.get(kind, {})
    return Attribute(
        kind,
        rule.get("type", kind),
        raw.get("is_array", False),
        raw.get("object_type"),
        frozenset(raw.get("profiles", ())),
        raw.get("required", False),
        frozenset(raw["enum"]) if "enum" in raw else None,
        tuple(rule["range"]) if "range" in rule else None,
        rule.get("max_len"),
    )


def _definition(raw: dict[str, Any], types: dict[str, Any]) -> Definition:
    attrs = {k: _attribute(a, types) for k, a in raw["attributes"].items()}
    return Definition(
        MappingProxyType(attrs),
        tuple((k, a.profiles) for k, a in attrs.items() if a.required),
        tuple((k, tuple(names)) for k, names in raw["constraints"].items()),
    )


def _classes(data: dict[str, Any]) -> dict[str, EventClass]:
    result = {}
    for name, raw in data["classes"].items():
        node = _definition(raw, data["types"])
        result[name] = EventClass(
            node.attributes,
            node.required,
            node.constraints,
            name,
            raw["uid"],
            raw["category_uid"],
            MappingProxyType({k.casefold(): v for k, v in raw["activities"].items()}),
        )
    return result


_data = json.loads(files(__package__).joinpath("schema.json").read_bytes())
patterns = MappingProxyType(
    {name: re.compile(rule["regex"]) for name, rule in _data["types"].items() if "regex" in rule}
)
version: str = _data["version"]
profiles: frozenset[str] = frozenset(_data["profiles"])
objects = MappingProxyType({k: _definition(v, _data["types"]) for k, v in _data["objects"].items()})
_names = _classes(_data)
_uids = {v.uid: v for v in _names.values()}
class_names = frozenset(_names)
del _data


def get_class(key: str | int) -> EventClass | None:
    """Return the class with this name or class_uid, or None."""
    return _names.get(key) if isinstance(key, str) else _uids.get(key)
