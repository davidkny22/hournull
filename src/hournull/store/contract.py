# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Define what a storage backend must provide. Times have a time zone and event IDs are UUIDs."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, NewType, Protocol
from uuid import UUID

from hournull.config.schema import Scope

REFERENCE_SECONDS = 600  # Allow ten minutes for a full scan of the public logs.

type Row = dict[str, Any]
type Cursor = tuple[datetime, UUID]
type Markers = frozenset[str]
ValidatedSQL = NewType("ValidatedSQL", str)


@dataclass(frozen=True, slots=True)
class StoredEvent:
    """Hold an event to store. Raise ValueError if its time has no time zone.

    `flagged` lists the paths of text that an attacker may have written. `observables` maps column
    names to (value, source OCSF path) pairs.
    """

    event: Row
    time: datetime
    flagged: tuple[str, ...]
    hz_event_id: UUID
    observables: Mapping[str, tuple[str | None, str]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.time.utcoffset() is None:
            raise ValueError("StoredEvent.time has no time zone. Pass a datetime with tzinfo set.")


@dataclass(frozen=True)
class StageReceipt:
    """Name the staged files and count the bytes written."""

    staged: list[str]
    bytes_written: int


@dataclass(frozen=True)
class ContextRecord:
    """Hold a service, an asset or a change. Fields that do not apply are None."""

    kind: Literal["service", "asset", "change"]
    name: str | None = None
    owner: str | None = None
    team: str | None = None
    host: str | None = None
    ip: str | None = None
    role: str | None = None
    service: str | None = None
    depends_on: list[str] | None = None
    hosts: list[str] | None = None
    time: datetime | None = None
    summary: str | None = None
    author: str | None = None


@dataclass(frozen=True)
class Filter:
    """Describe a condition on an indexed column.

    For contains and prefix, fold case as the column does for storage. Keep all spaces and
    trailing dots in the search text.
    """

    field: str
    op: Literal["eq", "ne", "in", "contains", "prefix", "gt", "gte", "lt", "lte", "exists"]
    value: Any = None


@dataclass(frozen=True)
class TypedQuery:
    """Hold the checked parameters of a tool call.

    A field that is None sets no condition. An event must meet every condition in `where`.
    lookup_context compares key and all service dependencies without regard to case. A store may
    also find an asset by another form of its IP address, as the built-in store does.
    """

    tool: Literal[
        "describe_store",
        "search_events",
        "entity_timeline",
        "count_by",
        "top_values",
        "lookup_context",
        "read_untrusted",
    ]
    classes: tuple[str, ...] | None = None
    datasets: tuple[str, ...] | None = None
    time_from: datetime | None = None
    time_to: datetime | None = None
    where: tuple[Filter, ...] = ()
    fields: tuple[str, ...] | None = None
    order: Literal["time_asc", "time_desc"] = "time_asc"
    limit: int | None = None
    after: Cursor | None = None
    field: str = ""
    k: int | None = None
    kind: str = ""
    value: str = ""
    key: str = ""
    event_id: UUID | None = None
    offset: int = 0


@dataclass(frozen=True)
class QueryResult:
    """Hold the rows of a query. `flagged` has the dotted paths of each row's flagged cells.

    `total_matched` is None for SQL, which does not count. The caller applies envelopes and byte
    limits. For read_untrusted, value contains the remaining text and chars counts the entire
    original string.
    """

    rows: list[Row]
    total_matched: int | None
    truncated: bool
    flagged: list[Markers]


@dataclass(frozen=True)
class StoreSchema:
    """Describe what a scope can see.

    `fields` maps each class to its field names, and each name to True if any event flags it.
    """

    datasets: tuple[str, ...]
    classes: tuple[str, ...]
    fields: dict[str, dict[str, bool]]
    time_from: datetime | None
    time_to: datetime | None
    # Indexed names that also occur in events. None means the store does not say.
    event_fields: frozenset[str] | None = None


class Backend(Protocol):
    """Store events and context. `capabilities` contains "sql" if its read handle can run SQL."""

    name: str
    capabilities: frozenset[str]

    def stage(self, dataset: str, events: Iterable[StoredEvent]) -> StageReceipt:
        """Save events without letting readers see them, and return a receipt."""

    def publish(self, staged: list[str]) -> None:
        """Let readers see staged events. Publishing the same names twice must add nothing."""

    def replace_context(self, dataset: str, records: Iterable[ContextRecord]) -> None:
        """Replace all context records of a dataset."""

    def open_readonly(self, variant: str = "clean", snapshot: Path | None = None) -> "ReadHandle":
        """Return a read handle.

        `variant` and `snapshot` have values other than the defaults only for the built-in store.
        """


class ReadHandle(Protocol):
    """Read a store.

    End each call within scope.max_seconds, and raise TimeoutError when the time runs out.
    """

    def schema(self, scope: Scope) -> StoreSchema:
        """Return the datasets, classes, fields and times that the scope can see."""

    def run(self, q: TypedQuery, scope: Scope) -> QueryResult:
        """Run a query within the scope and return its rows."""


class SQLReadHandle(ReadHandle, Protocol):
    """Read a store that can also run SQL."""

    def run_sql(self, sql: ValidatedSQL, scope: Scope) -> QueryResult:
        """Run a checked SQL query within the scope and return its rows."""


class BuiltinReadHandle(SQLReadHandle, Protocol):
    """Read the built-in store, which can also look for the value of an answer."""

    def value_exists(self, value: str, answer_type: str, datasets: list[str]) -> bool:
        """Return whether the value occurs in the events or context of the datasets."""
