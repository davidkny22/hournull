# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Validate event fields without including log text in diagnostics."""

import re
from collections.abc import Mapping
from typing import NamedTuple

from .schema import Attribute, Definition, get_class, objects, profiles


class Problem(NamedTuple):
    """The path of an invalid attribute and the reason, without the value."""

    path: str
    reason: str


def scalar_error(field: Attribute, value: object) -> str | None:
    """Return why a value does not fit an attribute, or None. For an array, supply one element.

    Raise ValueError when the schema has a type that hournull does not know.
    """
    kind = field.base
    if kind in ("integer_t", "long_t"):
        if type(value) is not int:
            return "An integer is required."
        if field.bounds and not field.bounds[0] <= value <= field.bounds[1]:
            return f"The integer must be between {field.bounds[0]} and {field.bounds[1]}."
        if field.enum is not None and value not in field.enum:
            return "The integer must be one of the values that OCSF defines for this attribute."
    elif kind == "string_t":
        if not isinstance(value, str):
            return "A string is required."
        if field.max_len is not None and len(value) > field.max_len:
            return f"The string must have at most {field.max_len} characters."
    elif kind == "object_t":
        if not isinstance(value, dict):
            return "An object is required."
    elif kind == "boolean_t":
        if type(value) is not bool:
            return "A boolean is required."
    elif kind == "float_t":
        if type(value) not in (int, float):
            return "A number is required."
    elif kind != "json_t":
        raise ValueError("The schema has an unsupported type.")
    return None


_SEGMENT = re.compile(r"([^\[\]]+)(\[[0-9]*\])?")


def _observable_path(root: Definition, name: str, active: set[str]) -> bool:
    """Resolve a schema path without requiring the referenced value to be present."""
    node: Definition | None = root
    for part in name.split("."):
        match = _SEGMENT.fullmatch(part)
        if node is None or match is None:
            return False
        field = node.attributes.get(match[1])
        if field is None or (match[2] and not field.is_array):
            return False
        if field.profiles and field.profiles.isdisjoint(active):
            return False
        node = objects[field.object_type] if field.object_type else None
    return True


def _check(
    root: Definition,
    node: Definition,
    data: Mapping[str, object],
    active: set[str],
    prefix: str,
    errors: list[Problem],
) -> None:
    for key, guards in node.required:
        if data.get(key) is None and (not guards or not guards.isdisjoint(active)):
            errors.append(Problem(prefix + key, "The attribute is required."))
    for kind, choices in node.constraints:
        count = sum(data.get(k) is not None for k in choices)
        if not count or (kind == "just_one" and count != 1):
            needed = "Exactly one" if kind == "just_one" else "At least one"
            errors.append(
                Problem(prefix.rstrip("."), f"{needed} of {', '.join(choices)} is required.")
            )
    for key, value in data.items():
        if value is None:
            continue
        field = node.attributes.get(key)
        if field is None:
            errors.append(
                Problem(
                    prefix.rstrip("."),
                    "The object has an attribute that OCSF does not define. Move it to unmapped.",
                )
            )
            continue
        path = prefix + key
        if field.profiles and field.profiles.isdisjoint(active):
            errors.append(
                Problem(
                    path,
                    f"The attribute needs {' or '.join(sorted(field.profiles))} "
                    "in metadata.profiles.",
                )
            )
            continue
        if field.is_array:
            if not isinstance(value, list):
                errors.append(Problem(path, "An array is required."))
                continue
            for index, item in enumerate(value):
                _item(root, field, item, active, f"{path}.{index}", errors)
        else:
            _item(root, field, value, active, path, errors)


def _item(
    root: Definition,
    field: Attribute,
    value: object,
    active: set[str],
    path: str,
    errors: list[Problem],
) -> None:
    reason = scalar_error(field, value)
    if reason:
        errors.append(Problem(path, reason))
    elif field.object_type and isinstance(value, dict):
        child = objects[field.object_type]
        if not child.attributes:
            return
        if field.object_type == "observable":
            name = value.get("name")
            if isinstance(name, str) and not _observable_path(root, name, active):
                errors.append(
                    Problem(
                        path + ".name",
                        "The name must be the path of an attribute that this event class has.",
                    )
                )
        _check(root, child, value, active, path + ".", errors)


def validate(event: Mapping[str, object]) -> list[Problem]:
    """Return every problem in an event, or an empty list. A null counts as a missing value."""
    uid = event.get("class_uid")
    cls = get_class(uid) if type(uid) is int else None
    if cls is None:
        return [Problem("class_uid", "The event must identify a known class.")]
    errors: list[Problem] = []
    metadata = event.get("metadata")
    names = metadata.get("profiles") if isinstance(metadata, dict) else None
    active: set[str] = set()
    if isinstance(names, list):
        for index, name in enumerate(names):
            if isinstance(name, str):
                if name not in profiles:
                    errors.append(
                        Problem(
                            f"metadata.profiles.{index}",
                            "OCSF does not define this profile. Correct its name or remove it.",
                        )
                    )
                else:
                    active.add(name)
    activity = event.get("activity_id")
    if type(activity) is int and event.get("type_uid") != cls.uid * 100 + activity:
        errors.append(
            Problem("type_uid", "The value must be class_uid times 100 plus activity_id.")
        )
    _check(cls, cls, event, active, "", errors)
    return errors
