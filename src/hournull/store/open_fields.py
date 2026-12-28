# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Identify objects whose keys come from the record instead of the schema."""

from collections.abc import Iterator
from typing import Any

from hournull.ocsf import class_names, get_class
from hournull.ocsf.schema import objects

# These attribute names have the same object type wherever they occur.
DEFINITIONS = [*objects.values(), *(get_class(key) for key in sorted(class_names))]
OPEN = frozenset(
    name
    for node in DEFINITIONS
    if node
    for name, attr in node.attributes.items()
    if attr.object_type and not objects[attr.object_type].attributes
)


JSON_FIELDS = frozenset(
    name
    for node in DEFINITIONS
    if node
    for name, attr in node.attributes.items()
    if attr.type == "json_t"
)
OPAQUE = OPEN | JSON_FIELDS


def parent(path: str) -> str:
    """Cut a path at the first object whose keys come from the log, and return it."""
    parts = path.split(".")
    for index, part in enumerate(parts):
        if part in OPAQUE:
            return ".".join(parts[: index + 1])
    return path


def roots(value: Any, prefix: str = "") -> Iterator[str]:
    """Yield the path of each object whose keys come from the log and of each JSON field."""
    if isinstance(value, list):
        for index, child in enumerate(value):
            yield from roots(child, f"{prefix}{index}.")
    elif isinstance(value, dict):
        for key, child in value.items():
            if (key in OPEN and isinstance(child, dict)) or (
                key in JSON_FIELDS and isinstance(child, str | dict | list)
            ):
                yield prefix + key
            elif isinstance(child, dict | list):
                yield from roots(child, prefix + key + ".")


def protect(event: dict[str, Any], flags: tuple[str, ...]) -> tuple[str, ...]:
    """Return the flags with a flag added for each path that `roots` finds."""
    extra = [path for path in roots(event) if path not in flags]
    if not extra:
        return flags
    combined = [*flags, *extra]
    if "unmapped" in combined:
        combined.remove("unmapped")
        combined.append("unmapped")
    return tuple(combined)
