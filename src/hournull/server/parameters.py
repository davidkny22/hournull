# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Typed arguments shared by tool discovery and validation."""

from datetime import UTC, datetime
from typing import Annotated, Literal, NotRequired, Required, TypedDict, get_args
from uuid import UUID

from pydantic import AfterValidator, ConfigDict, Field, TypeAdapter, WithJsonSchema, with_config

from hournull.store.contract import Filter, Row
from hournull.store.forms import INDEXED, OBSERVABLES

STORED_FORM = " Shipped packs store hosts up to the first dot and users without the domain."
TIME_FORM = (
    "Use YYYY-MM-DDTHH:MM:SS with optional microseconds and UTC offset. No offset means UTC."
)
TIME_PATTERN = (
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(\.[0-9]{1,6})?([Zz]|[+-]([01][0-9]|2[0-3]):[0-5][0-9])?$"
)


def instant(value: str) -> datetime:
    """Return an ISO 8601 time in UTC. A time without an offset is already UTC.

    Raise ValueError if it is not a time and OverflowError if UTC cannot represent it.
    """
    dt = datetime.fromisoformat(value.upper())
    return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)


def _time(value: str) -> str:
    try:
        instant(value)
    except (ValueError, OverflowError):
        raise ValueError(TIME_FORM) from None
    return value


Timestamp = Annotated[
    str, Field(pattern=TIME_PATTERN, description=TIME_FORM), AfterValidator(_time)
]
EventId = Annotated[
    str,
    Field(
        pattern=r"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$",
        description="Use the hz_event_id from an event.",
    ),
    AfterValidator(lambda s: str(UUID(s))),
]
Name = Annotated[str, Field(min_length=1)]


def _observable(value: str) -> str:
    if value not in OBSERVABLES:
        raise ValueError("Choose an observable column.")
    return value


Columns = Annotated[str, AfterValidator(_observable)]
Numbers = Literal["class_uid", "activity_id"]
Index = Annotated[
    Columns | Numbers | Literal["time"],
    Field(description="Choose an indexed column."),
    WithJsonSchema({"type": "string", "enum": list(INDEXED)}),
]
Compare = Literal["eq", "ne", "gt", "gte", "lt", "lte"]
Strict = with_config(ConfigDict(extra="forbid", strict=True))


@Strict
class Exists(TypedDict, total=False):
    """Describe a condition that any present value meets."""

    field: Required[Index]
    op: Required[Annotated[Literal["exists"], Field(description="Match any present value.")]]
    value: Annotated[None, Field(description="Omit value or supply null.")]


@Strict
class Comparison[T, V](TypedDict):
    """Describe a condition that compares a column with one value."""

    field: Annotated[T, Field(description="Choose an indexed column of this type.")]
    op: Annotated[Compare, Field(description="Compare for equality, inequality or order.")]
    value: Annotated[V, Field(description="Supply one value of the column's type.")]


@Strict
class Membership[T, V](TypedDict):
    """Describe a condition that any value of a list meets."""

    field: Annotated[T, Field(description="Choose an indexed column of this type.")]
    op: Annotated[Literal["in"], Field(description="Match any listed value.")]
    value: Annotated[list[V], Field(description="Supply a list of values of the column's type.")]


@Strict
class TextMatch(TypedDict):
    """Describe a condition on part of a column's text."""

    field: Annotated[Columns, Field(description="Choose an observable column.")]
    op: Annotated[
        Literal["contains", "prefix"],
        Field(
            description="Match literal text anywhere or at the start."
            " Case matters after normalization."
        ),
    ]
    value: Annotated[str, Field(description="Supply the text to match.")]


_Rules = (
    Exists
    | TextMatch
    | Comparison[Columns, str]
    | Comparison[Numbers, int]
    | Comparison[Literal["time"], Timestamp]
    | Membership[Columns, str]
    | Membership[Numbers, int]
    | Membership[Literal["time"], Timestamp]
)

Condition = Annotated[
    _Rules,
    WithJsonSchema(
        {
            "type": "object",
            "additionalProperties": False,
            "required": ["field", "op"],
            "properties": {
                "field": {"type": "string", "enum": list(INDEXED)},
                "op": {"type": "string", "enum": list(get_args(Filter.__annotations__["op"]))},
                "value": {
                    "description": "Use integers for class_uid and activity_id, timestamps "
                    "for time and strings otherwise. Supply a list for in, omit value or "
                    "use null for exists, and use contains or prefix only for literal, "
                    "case-sensitive text after normalization." + STORED_FORM
                },
            },
        }
    ),
]


@Strict
class Cursor(TypedDict):
    time: Timestamp
    hz_event_id: EventId


# The docstring of each class below that a tool uses is the description an agent reads.
@Strict
class Describe(TypedDict, total=False):
    """List the visible time range, datasets, classes and fields with their flags.

    Narrow by class if the result is cut."""

    classes: Annotated[
        list[Name],
        Field(description="Select class names from describe_store. Omit for all classes."),
    ]


@Strict
class Interval(TypedDict, total=False):
    """Hold the time range that several tools accept."""

    time_from: Annotated[
        Timestamp, Field(description="Include events at or after this time. " + TIME_FORM)
    ]
    time_to: Annotated[
        Timestamp, Field(description="Include events at or before this time. " + TIME_FORM)
    ]


@Strict
class Selection(Describe, Interval, total=False):
    """Hold the filters that the search and count tools accept."""

    datasets: Annotated[
        list[Name],
        Field(
            description="Select datasets from describe_store. Omit to search all visible datasets."
        ),
    ]
    where: Annotated[
        list[Condition],
        Field(
            description="Require all tests to match indexed columns. Missing values never match."
        ),
    ]


@Strict
class Page(TypedDict, total=False):
    """Hold the paging parameters that the search tools accept."""

    limit: Annotated[
        int, Field(gt=0, description="Return at most this many events within the scope limits.")
    ]
    after: Annotated[
        Cursor,
        Field(description="Copy next from the previous result to continue in the same order."),
    ]


@Strict
class Search(Selection, Page, total=False):
    """Find events and count all matches, including those before the cursor.

    Retry oversized rows with fewer fields before following next past them."""

    fields: Annotated[
        list[Name],
        Field(
            description="Select OCSF paths such as src_endpoint.ip or answers.0.rdata "
            "with zero-based indexes. Omit for whole events."
        ),
    ]
    order: Annotated[
        Literal["time_asc", "time_desc"],
        Field(
            description="Sort by time, earliest first by default. Ties use ascending event IDs.",
            json_schema_extra={"default": "time_asc"},
        ),
    ]


@Strict
class Timeline(Interval, Page):
    """Find an entity's events earliest first.

    Follow next or use search_events with fewer fields for oversized rows."""

    kind: Annotated[
        Literal["ip", "user", "host", "process", "domain", "url", "file_hash"],
        Field(description="Choose an observable. An IP matches source or destination."),
    ]
    value: Annotated[
        str, Field(description="Supply the exact value to match after normalization." + STORED_FORM)
    ]


@Strict
class Count(Selection):
    """Count matching events per present value in ascending value order."""

    field: Index


@Strict
class Top(Count, total=False):
    """Rank present values by descending count, breaking ties by ascending value."""

    k: Annotated[
        int,
        Field(
            gt=0, description="Return up to this many groups. The default is the scope's row limit."
        ),
    ]


@Strict
class Lookup(TypedDict):
    """Find context records, including reverse service dependencies or changes newest first."""

    kind: Annotated[
        Literal["service", "asset", "owner", "change"],
        Field(description="Choose the kind of context to retrieve."),
    ]
    offset: NotRequired[
        Annotated[
            int,
            Field(
                ge=0,
                description="Skip this many records. Continue with next_offset until it is null.",
                json_schema_extra={"default": 0},
            ),
        ]
    ]
    key: Annotated[
        str,
        Field(
            description="Use a service name for service or change, a host or IP for asset,"
            " or an owner or team name for owner."
        ),
    ]


@Strict
class Read(TypedDict, total=False):
    """Read a flagged string in slices. Continue with next_offset until it is null."""

    event_id: Required[EventId]
    field: Required[
        Annotated[
            Name,
            Field(description="Select a flagged OCSF string path with zero-based array indexes."),
        ]
    ]
    offset: Annotated[
        int,
        Field(
            ge=0,
            description="Start at this Unicode code point index, counting from zero.",
            json_schema_extra={"default": 0},
        ),
    ]


MODELS: dict[str, TypeAdapter[Row]] = {
    name: TypeAdapter(model)
    for name, model in {
        "describe_store": Describe,
        "search_events": Search,
        "entity_timeline": Timeline,
        "count_by": Count,
        "top_values": Top,
        "lookup_context": Lookup,
        "read_untrusted": Read,
    }.items()
}
