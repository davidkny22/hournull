# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Produce events and the provenance needed for intake and salvage."""

from datetime import datetime
from typing import Any

from .entries import PLACEHOLDER
from .fields import Fields, put, text
from .model import ConvertedEvent, Data, Entry, Route
from .observables import observe
from .times import milliseconds, parse_time
from .transforms import transform


def _evaluate(entry: Entry, raw: Any) -> Any:
    value = transform(raw, entry.transforms)
    if value is not None and entry.parser:
        return parse_time(text(value), entry.parser, entry.zone)
    return value


def _activity(route: Route, fields: Fields) -> str | None:
    choice = route.activity
    if choice is None or isinstance(choice, str):
        return choice
    for entry in choice if isinstance(choice, tuple) else (choice,):
        try:
            value = _evaluate(entry, fields.source(entry, consume=False))
        except ValueError:
            return "Other"
        if value is not None:
            caption = text(value)
            return caption if caption.casefold() in route.schema.activities else "Other"
    return None


def _read(entry: Entry, fields: Fields, path: str, result: ConvertedEvent) -> tuple[Any, Any]:
    # A transform can discard a value. Delay consumption until its outcome is known.
    secondary = path != "time" and entry.parser is not None
    defer = bool(entry.transforms) or entry.kind == "template"
    raw = fields.source(entry, consume=not (defer or secondary))
    try:
        value = _evaluate(entry, raw)
    except ValueError:
        result.failed.add(path)
        value = raw
    if defer and not secondary:
        if entry.kind == "from":
            if raw is not None and (value is not None or raw == ""):
                fields.get(entry.argument, consume=True)
        elif entry.kind == "template":
            for name in PLACEHOLDER.findall(entry.argument):
                if value is not None or fields.get(name) in (None, ""):
                    fields.get(name, consume=True)
    return raw, value


def convert_route(route: Route, fields: Fields) -> ConvertedEvent:
    """Map a record as the route says and return the event.

    Fields that the route does not read go under unmapped. An event without a usable time carries a
    rejection.
    """
    result = ConvertedEvent({}, "", None, route.schema.name, _activity(route, fields))
    flags = list(route.flagged)
    result.trusted = route.trusted
    for path, choice in route.mapping.items():
        if isinstance(choice, tuple):
            for entry in choice:
                raw, value = _read(entry, fields, path, result)
                if value is not None or path in result.failed:
                    break
        else:
            entry = choice
            if not entry.transforms and entry.kind == "from" and not entry.parser:
                raw = value = fields.source(entry)
            else:
                raw, value = _read(entry, fields, path, result)
        source = path if entry.kind == "value" else entry.argument
        if path == "time":
            if isinstance(value, datetime):
                result.instant = value
                result.original_time = (
                    text(raw) if raw is not None else text(transform(raw, entry.transforms))
                )
                result.sources[path] = source
            continue
        if value is None:
            continue
        if isinstance(value, datetime):
            value = milliseconds(value)
        if path in route.json_paths:
            if isinstance(value, dict | list):
                value = text(value)
            if isinstance(value, str) and path not in flags:
                flags.append(path)
        if entry.kind == "value" and isinstance(value, str | list | dict):
            result.trusted += (path,)
        put(result.event, path, value)
        result.sources[path] = source
    if result.instant is None:
        result.rejection = (
            "The event time is missing or invalid. Check time in the pack's map, or instant in "
            "its converter."
        )
        if "time" not in result.failed and isinstance(route.mapping.get("time"), tuple):
            result.rejection = (
                "The record gives no time zone or usable timestamp. "
                "Check the time sources in the pack's map. Set tz for times without a zone."
            )
    rest = fields.unmapped()
    if rest:
        result.event["unmapped"] = rest
    result.flagged = tuple([p for p in flags if p != "unmapped"] + ["unmapped"])
    observe(result, route.observables)
    return result


def passthrough(
    event: Data, original_time: str, instant: datetime, class_name: str
) -> ConvertedEvent:
    """Return an audit event that intake validates but neither fills nor repairs."""
    return ConvertedEvent(
        event,
        original_time,
        instant,
        class_name,
        flagged=("api.request.data", "actor.application.name"),
        passthrough=True,
    )
