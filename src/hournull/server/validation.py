# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Translate validated tool arguments into the storage contract."""

from typing import Any, get_args
from uuid import UUID

from pydantic import ValidationError

from hournull.config.schema import Scope
from hournull.ocsf import get_class
from hournull.store.contract import Filter, Row, StoreSchema, TypedQuery
from hournull.store.forms import INDEXED, OBSERVABLES

from . import budget
from .names import choices, index_error
from .parameters import MODELS, TIME_FORM, instant


class ParameterError(Exception):
    """A safe explanation for the caller."""


class Refusal(ParameterError):
    """A policy refusal before the store is asked to execute a query."""


class RefusedResult(dict[str, Any]):
    """Mark an error item that the audit log must record as refused."""


def _condition_error(name: str, item: Row) -> str:
    """Return a sentence that says how to correct a condition in `where`."""
    field = item.get("field")
    op = item.get("op")
    if field not in INDEXED:
        return f"Choose {name}.field from {', '.join(INDEXED)}."
    allowed = get_args(Filter.__annotations__["op"])
    if op not in allowed:
        return f"Choose {name}.op from {', '.join(allowed)}."
    if op in ("prefix", "contains") and field not in OBSERVABLES:
        return f"{name}.op {op} requires a text field. Choose from {', '.join(OBSERVABLES)}."
    for key in item:
        if key not in ("field", "op", "value"):
            return f"Remove {name}.{key}. Only field, op and value are allowed."
    if op == "exists":
        return f"For exists, omit {name}.value or use null."
    expected = "a string" if field in OBSERVABLES else "an integer"
    if field == "time":
        expected = "a timestamp"
    if op == "in":
        expected = "a list of " + expected.split()[-1] + "s"
    return f"Supply {expected} for {name}.value." + (" " + TIME_FORM if field == "time" else "")


def _explain(tool: str, args: Row, exc: ValidationError) -> str:
    """Return a sentence that says how to correct the first invalid argument."""
    error = exc.errors(include_input=False, include_context=False, include_url=False)[0]
    loc = error["loc"]
    if not loc:
        return "Supply the tool arguments as a JSON object."
    if loc[0] == "where" and len(loc) > 1:
        index = loc[1]
        item = args["where"][index]
        if isinstance(item, dict):
            return _condition_error(f"where[{index}]", item)
        return f"Supply an object with field and op at where[{index}]."
    name = ".".join(map(str, loc))
    if error["type"] == "extra_forbidden":
        keys = (
            MODELS[tool].json_schema()["properties"] if len(loc) == 1 else ("time", "hz_event_id")
        )
        return f"Remove {name}. Use only {', '.join(keys)}."
    if loc[0] in ("time_from", "time_to") or loc[-1] == "time":
        return f"Check {name}. {TIME_FORM}"
    if loc[-1] in ("event_id", "hz_event_id"):
        return f"Use a hyphenated event UUID for {name}."
    if loc[0] == "field" and tool in ("count_by", "top_values"):
        return f"Choose field from {', '.join(INDEXED)}."
    return f"Check {name}. {error['msg']}."


def parse(tool: str, arguments: Row) -> TypedQuery:
    """Check the arguments of a tool and return them as a query.

    Raise Refusal if the tool is unknown and ParameterError if an argument is invalid.
    """
    if tool not in MODELS:
        raise Refusal(f"Choose a tool from {', '.join(MODELS)}.")
    try:
        args = MODELS[tool].validate_python(arguments)
    except ValidationError as exc:
        raise ParameterError(_explain(tool, arguments, exc)) from None
    for key in ("classes", "datasets", "fields"):
        if key in args:
            # Some models send an empty list for a filter they do not want.
            args[key] = tuple(args[key]) or None
    for key in ("time_from", "time_to"):
        if key in args:
            args[key] = instant(args[key])
    if "after" in args:
        cursor = args["after"]
        args["after"] = (instant(cursor["time"]), UUID(cursor["hz_event_id"]))
    if "event_id" in args:
        args["event_id"] = UUID(args["event_id"])
    if "where" in args:
        args["where"] = tuple(_filter(item) for item in args["where"])
    return TypedQuery(**{"tool": tool, **args})


def _filter(item: Row) -> Filter:
    value: Any = item.get("value")
    if item["field"] == "time" and value is not None:
        value = [instant(x) for x in value] if item["op"] == "in" else instant(value)
    return Filter(item["field"], item["op"], value)


def check_names(query: TypedQuery, schema: StoreSchema, scope: Scope) -> None:
    """Check that the scope can see each dataset, class and field that a query names.

    Raise Refusal for a dataset or class that the scope does not grant. Raise ParameterError for a
    granted one that the store does not hold and for an unknown field.
    """
    for key, names, allowed, grants in (
        ("datasets", query.datasets, schema.datasets, scope.datasets),
        ("classes", query.classes, schema.classes, scope.classes),
    ):
        for i, name in enumerate(names or ()):
            if name not in allowed:
                message = choices(key, i, name, allowed)
                if name in grants or ("*" in grants and (key == "datasets" or get_class(name))):
                    raise ParameterError(message)
                raise Refusal(message)
    paths = query.fields or ()
    if query.tool == "read_untrusted":
        paths = (query.field,)
    for i, path in enumerate(paths):
        budget.check()
        label = "field" if query.tool == "read_untrusted" else f"fields[{i}]"
        if reason := index_error(query, schema, label, path):
            raise ParameterError(reason)
        parts = path.split(".")
        normalized = ".".join("0" if p.isdecimal() else p for p in parts)
        if (
            all(parts)
            and all(
                not p.isdecimal() or (p.isascii() and (p == "0" or not p.startswith("0")))
                for p in parts
            )
            and any(
                normalized in group or ("unmapped" in group and path.startswith("unmapped."))
                for group in schema.fields.values()
            )
        ):
            continue
        raise ParameterError(
            f"Choose {label} from the OCSF paths in describe_store. Use zero-based array indexes."
        )
