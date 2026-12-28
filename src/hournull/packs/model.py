# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Contracts shared by mapping packs and intake."""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime
from functools import cached_property
from typing import Any, Literal
from zoneinfo import ZoneInfo

from hournull.intake import ExportInfo
from hournull.ocsf import EventClass

type Data = dict[str, Any]
type Operation = tuple[str, Any]


@dataclass
class ConvertedEvent:
    """An event from a mapping pack, before intake completes and validates it.

    original_time is the source text and instant is that time with its zone. flagged, trusted,
    observed and sources hold OCSF paths, and failed holds the paths whose transform failed. A
    reason in rejection rejects the event. passthrough marks a complete OCSF event that intake must
    not change.
    """

    event: Data
    original_time: str
    instant: datetime | None
    class_name: str
    activity: str | None = None
    flagged: tuple[str, ...] = ()
    observables: dict[str, str | None] = field(default_factory=dict)
    observed: dict[str, str] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)
    failed: set[str] = field(default_factory=set)
    rejection: str | None = None
    passthrough: bool = False
    trusted: tuple[str, ...] = ()


type Converter = Callable[[Data | str, ExportInfo | None], Iterable[ConvertedEvent]]


@dataclass(frozen=True)
class Entry:
    """One way to get a value: from a field, from a template or as a constant."""

    kind: str
    argument: Any
    transforms: tuple[Operation, ...]
    parser: Operation | None
    zone: ZoneInfo | None


@dataclass(frozen=True)
class Route:
    """One route of a mapping pack: its conditions, its parser and its map."""

    schema: EventClass
    activity: str | Entry | tuple[Entry, ...] | None
    conditions: tuple[Data, ...]
    parser: str | re.Pattern[str] | None
    mapping: dict[str, Entry | tuple[Entry, ...]]
    flagged: tuple[str, ...]
    observables: dict[str, str]
    trusted: tuple[str, ...] = ()

    @cached_property
    def json_paths(self) -> frozenset[str]:
        """Return the mapped paths that hold JSON as text."""
        return frozenset(
            path
            for path in self.mapping
            if (attr := self.schema.lookup(path)) and attr.type == "json_t"
        )


@dataclass(frozen=True)
class Pack:
    """A mapping pack with routes or a converter. native is a field name or a line pattern."""

    name: str
    version: int
    ocsf_version: str
    sourcetypes: tuple[str, ...]
    native: str | re.Pattern[str] | None
    routes: tuple[Route, ...]
    converter: Converter | None

    @cached_property
    def maps_objects(self) -> bool:
        """Return whether a route maps a whole object."""
        return any(
            attr.object_type
            for route in self.routes
            for path in route.mapping
            if (attr := route.schema.lookup(path))
        )


@dataclass(frozen=True)
class Conversion:
    """The result for one record: its status, the pack that took it and its events."""

    status: Literal["unmatched", "unrouted", "converted"]
    pack: Pack | None
    events: Iterable[ConvertedEvent] = ()
