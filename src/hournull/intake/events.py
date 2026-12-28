# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Prepare validated events without exposing source values in diagnostics."""

import json
import re
from collections.abc import Iterator
from datetime import UTC
from secrets import randbits
from time import time_ns
from uuid import UUID

from hournull import ocsf
from hournull.packs import ConvertedEvent, Pack, milliseconds, observe
from hournull.store.writer import EncodedEvent, field_names

from .flags import encode_json_fields, filled_text, flagged, reindex

_SURROGATE = re.compile(r"\\\\|\\ud[89ab]..\\ud[c-f]..|(\\ud[89a-f]..)")


def identifiers() -> Iterator[UUID]:
    """Yield UUIDv7 identifiers in ascending order, even when the clock stops or goes back."""
    # UUIDv7 has 48 timestamp bits and 74 payload bits around the version and variant.
    last = -1
    payload = 0
    while True:
        stamp = time_ns() // 1_000_000
        if stamp > last:
            last, payload = stamp, randbits(74)
        else:
            payload += 1
            if payload == 1 << 74:
                last, payload = last + 1, 0
        yield UUID(
            int=(last << 80)
            | (7 << 76)
            | ((payload >> 62) << 64)
            | (2 << 62)
            | (payload & ((1 << 62) - 1))
        )


def check(
    item: ConvertedEvent,
    pack: Pack,
    ids: Iterator[UUID],
    shapes: dict[frozenset[str], frozenset[str]],
) -> EncodedEvent | str:
    """Complete, repair and validate a converted event, and encode it for the store.

    Return the encoded event, or the reason for its rejection without any value from the log. Raise
    KeyError for an unknown class or activity, and TypeError or ValueError for a value that JSON
    cannot hold.
    """
    if item.rejection or item.instant is None or item.instant.utcoffset() is None:
        if item.rejection in (
            "The event XML is invalid.",
            (
                "The record gives no time zone or usable timestamp. "
                "Check the time sources in the pack's map. Set tz for times without a zone."
            ),
        ):
            return item.rejection
        return (
            (
                "The converter rejected the event or gave a time without a zone. "
                "Check its rejection and instant."
            )
            if item.instant
            else (
                "The event time is missing or invalid. Check time in the pack's map, or instant "
                "in its converter."
            )
        )
    instant = item.instant.astimezone(UTC)
    event = item.event
    filled = () if item.passthrough else filled_text(event)
    if not item.passthrough:
        if pack.converter or pack.maps_objects:
            encode_json_fields(item)
        event["time"] = milliseconds(instant)
        ocsf.fill(
            event,
            class_name=item.class_name,
            pack=pack.name,
            ocsf_version=pack.ocsf_version,
            original_time=item.original_time,
            activity=item.activity,
        )
    errors = ocsf.validate(event)
    repaired = not item.passthrough and bool(errors or item.failed)
    if repaired:
        removed: list[str] = []
        errors = ocsf.salvage(event, item.sources, failed=item.failed, removed=removed)
        if removed:
            # Inner removals refer to the original indices of their outer arrays.
            levels: dict[int, list[str]] = {}
            for path in removed:
                levels.setdefault(path.count("."), []).append(path)
            for depth in sorted(levels, reverse=True):
                reindex(item, levels[depth])
    if errors:
        problem = errors[0]
        return f"{problem.path}: {problem.reason}" if problem.path else problem.reason
    # A converter can supply non-finite numbers or non-JSON objects under unmapped.
    encoded = json.dumps(event, allow_nan=False, separators=(",", ":"))
    # A Python converter can supply a lone surrogate, which is not valid Unicode.
    if "\\ud" in encoded and any(match[1] for match in _SURROGATE.finditer(encoded)):
        return (
            "The event could not be validated or encoded. Check the values that its pack or "
            "converter supplies."
        )
    # Routes have already computed their columns. Salvage may remove their sources.
    if repaired or pack.converter:
        observe(item, item.observed)
    columns = {key: (item.observables[key], path) for key, path in item.observed.items()}
    paths = field_names(event)
    return EncodedEvent(
        encoded,
        instant,
        flagged(item, filled),
        next(ids),
        columns,
        event["class_uid"],
        event["activity_id"],
        shapes.setdefault(paths, paths),
    )
