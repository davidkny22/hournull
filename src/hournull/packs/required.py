# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Tell whether an event holds what OCSF requires, before the import would reject it."""

from functools import cache

from hournull.ocsf import get_class
from hournull.ocsf.schema import Definition, objects
from hournull.ocsf.validation import scalar_error

from .model import Data

# The import fills in what these lack.
_FILLED = frozenset(
    ("activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time", "type_uid")
)


@cache
def _needs(name: str, event: bool) -> tuple[frozenset[str], tuple[tuple[str, ...], ...]]:
    """Return the attributes that a class or an object needs, and the lists it needs one of."""
    node = get_class(name) if event else objects[name]
    if node is None:
        raise ValueError("The class is not in the schema.")
    needed = frozenset(name for name, profiles in node.required if not profiles)
    return needed - _FILLED if event else needed, tuple(choices for _, choices in node.constraints)


def _usable(name: str, node: Definition, data: Data, event: bool = False) -> set[str] | None:
    """Return the attributes that stay in an object, or None if it then lacks a required one.

    The import moves a value that does not fit its type aside, and an object that is left empty.
    """
    kept = set()
    for key, value in data.items():
        if event and key in _FILLED:
            continue
        field = node.attributes[key]
        if field.object_type and isinstance(value, dict):
            inner = _usable(field.object_type, objects[field.object_type], value)
            if inner is None:
                return None
            if not inner:
                continue
        elif not field.is_array and scalar_error(field, value):
            continue
        kept.add(key)
    if not kept and not event:
        return kept
    needed, choices = _needs(name, event)
    if not needed <= kept or any(kept.isdisjoint(names) for names in choices):
        return None
    return kept


def complete(event: Data, class_name: str) -> bool:
    """Return whether an event of a class holds every object and value that OCSF requires."""
    node = get_class(class_name)
    return node is not None and _usable(class_name, node, event, event=True) is not None
