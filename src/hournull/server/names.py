# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Write the error messages for unknown datasets, classes and fields."""

import tomllib
from difflib import get_close_matches
from importlib.resources import files

from hournull.ocsf import get_class
from hournull.store.contract import StoreSchema, TypedQuery
from hournull.store.forms import INDEXED

with files(__package__).joinpath("observable_paths.toml").open("rb") as stream:
    _SUFFIXES = tomllib.load(stream)

# Leave space in the smallest response for the error and JSON escaping.
_NAME_BUDGET = 500


def choices(key: str, index: int, name: str, allowed: tuple[str, ...]) -> str:
    """Return an error that names the allowed choices, or the closest ones if there are many."""
    label = f"{key}[{index}]"
    if not allowed:
        return f"Remove {label}. This scope has no visible {key}."
    names = ", ".join(allowed)
    if len(names) <= _NAME_BUDGET:
        return f"Choose {label} from {names}."
    # Even a distant spelling should lead to a visible choice.
    nearest = get_close_matches(name, allowed, n=3, cutoff=0)
    examples = ", ".join(n for n in nearest if len(n) <= _NAME_BUDGET // 3)
    hint = f" Nearby names include {examples}." if examples else ""
    return f"Check {label}.{hint} Call describe_store for all visible {key}."


def index_error(query: TypedQuery, schema: StoreSchema, label: str, column: str) -> str | None:
    """Return an error if a field is an indexed column instead of an OCSF path, or None if not."""
    # The catalog includes every observable even when no event has that key.
    # An object such as user can also be present in the event itself.
    if column not in INDEXED:
        return None
    if schema.event_fields is not None:
        if column in schema.event_fields:
            return None
    elif column not in _SUFFIXES:
        return None
    if query.tool == "search_events" and any(
        path.startswith(column + ".") for group in schema.fields.values() for path in group
    ):
        return None
    classes = schema.classes if query.classes is None else query.classes
    paths = set()
    for name in classes:
        cls = get_class(name)
        if cls is None:
            continue
        for path in schema.fields[name]:
            if any(
                path == s or path.endswith("." + s) for s in _SUFFIXES.get(column, ())
            ) and cls.lookup(path):
                paths.add(path)
    message = f"{label} needs an OCSF path. {column} is an indexed column."
    if paths:
        message += " Matching paths include " + ", ".join(sorted(paths)) + "."
        if query.tool == "read_untrusted":
            message += " Only flagged strings can be read with read_untrusted."
    else:
        message += " Check describe_store for available paths."
    return message
