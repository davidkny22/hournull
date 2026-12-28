# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Select the first matching pack, then its first accepting route."""

import re
from collections.abc import Iterable

from hournull.intake import RawRecord

from .conversion import convert_route
from .fields import MISSING, Fields, text
from .model import Conversion, Data, Pack, Route
from .payload import parse


def _present(value: object) -> bool:
    return value is not MISSING and value is not None


def matches(pack: Pack, record: RawRecord) -> bool:
    """Return whether a pack takes a record. A Splunk source type, if present, decides alone."""
    if record.splunk_sourcetype is not None:
        return record.splunk_sourcetype in pack.sourcetypes
    rule = pack.native
    if isinstance(rule, str):
        return isinstance(record.payload, dict) and _present(
            Fields(record.payload, record.export).get(rule)
        )
    return (
        isinstance(rule, re.Pattern)
        and isinstance(record.payload, str)
        and rule.search(record.payload) is not None
    )


def _accept(fields: Fields, test: Data) -> bool:
    value = fields.get(test["field"])
    if "exists" in test:
        return _present(value) is test["exists"]
    if not _present(value):
        return False
    if "prefix" in test:
        return text(value).startswith(text(test["prefix"]))
    actual = text(value)
    if "equals" in test:
        return actual == text(test["equals"])
    return any(actual == text(choice) for choice in test["in"])


def _fields(route: Route, record: RawRecord) -> Fields | None:
    payload = record.payload
    if route.parser is not None:
        if not isinstance(payload, str):
            return None
        data = parse(payload, route.parser, record.w3c_fields)
        if data is None:
            return None
        return Fields(data, record.export, flat=True)
    return Fields(payload if isinstance(payload, dict) else {}, record.export)


def convert(record: RawRecord, packs: Iterable[Pack], *, force: str | None = None) -> Conversion:
    """Convert a readable record with the first pack that matches it, or with the pack named force.

    The status of the result is unmatched when no pack takes the record and unrouted when no
    route of the pack does. Raise ValueError when no pack has the name force.
    """
    for pack in packs:
        if not (pack.name == force if force is not None else matches(pack, record)):
            continue
        if pack.converter:
            return Conversion("converted", pack, pack.converter(record.payload, record.export))
        # Conditions only inspect fields. Only the selected route consumes them.
        parsed: dict[str | re.Pattern[str] | None, Fields | None] = {}
        for route in pack.routes:
            if route.parser not in parsed:
                parsed[route.parser] = _fields(route, record)
            fields = parsed[route.parser]
            if fields is not None and all(_accept(fields, test) for test in route.conditions):
                return Conversion("converted", pack, (convert_route(route, fields),))
        return Conversion("unrouted", pack)
    if force is not None:
        raise ValueError(
            f"{force}: The requested pack was not found. Supply the name of a loaded pack."
        )
    return Conversion("unmatched", None)
