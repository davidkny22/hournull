# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare the results of the search tools with the same events chosen in Python."""

import json
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from uuid import UUID

from hournull.config.schema import Scope
from hournull.store.contract import Filter, StoredEvent, TypedQuery

from .fixture import ALL, DATASETS, EVENTS, HIGH, LOW, MESSAGE
from .session import Session, equal

type Selection = list[tuple[str, StoredEvent]]
SEARCH = TypedQuery("search_events")


def pages(s: Session, q: TypedQuery, selection: Selection, scope: Scope = ALL) -> None:
    """Follow a search from page to page and compare every row with the selected events.

    Raise AssertionError at the first difference.
    """
    # A stable time sort retains the original increasing IDs in each tie.
    ordered = sorted(selection, key=lambda pair: pair[1].time, reverse=q.order == "time_desc")
    cap = min(q.limit or scope.max_rows, scope.max_rows)
    for start in range(0, max(1, len(ordered)), cap):
        result = s.reader.run(q, scope)
        expected = ordered[start : start + cap]
        equal("total_matched", result.total_matched, len(ordered))
        equal("Page length", len(result.rows), len(expected))
        equal("truncated", result.truncated, start + cap < len(ordered))
        for row, (dataset, e), flags in zip(result.rows, expected, result.flagged, strict=True):
            equal("Ordered ID", row["hz_event_id"], str(e.hz_event_id))
            equal("Dataset", row["dataset"], dataset)
            equal("Time", datetime.fromisoformat(row["time"]), e.time)
            equal("Event", row["event"], e.event)
            equal("Flagged paths", flags, {"event." + p for p in e.flagged})
        if result.truncated:
            last = result.rows[-1]
            q = replace(q, after=(datetime.fromisoformat(last["time"]), UUID(last["hz_event_id"])))


def time_from(s: Session) -> None:
    """Check that time_from includes the events at exactly that time."""
    pages(s, replace(SEARCH, time_from=LOW), [(d, e) for d, e in EVENTS if e.time >= LOW])


def time_to(s: Session) -> None:
    """Check that time_to includes the events at exactly that time."""
    pages(s, replace(SEARCH, time_to=HIGH), [(d, e) for d, e in EVENTS if e.time <= HIGH])


def time_asc(s: Session) -> None:
    """Check that a search returns the oldest events first."""
    pages(s, SEARCH, EVENTS)


def time_desc(s: Session) -> None:
    """Check that a search in the order time_desc returns the newest events first."""
    pages(s, replace(SEARCH, order="time_desc"), EVENTS)


def after_total(s: Session) -> None:
    """Check that total_matched also counts the events before the cursor."""
    for q in (SEARCH, TypedQuery("entity_timeline", kind="host", value="NODE0.")):
        first = s.reader.run(replace(q, limit=1), ALL).rows[0]
        after = (datetime.fromisoformat(first["time"]), UUID(first["hz_event_id"]))
        result = s.reader.run(replace(q, after=after, limit=1), ALL)
        equal(
            "Total matched with a cursor",
            result.total_matched,
            sum(not q.kind or e.observables["host"][0] == "node0" for _, e in EVENTS),
        )


def timeline(s: Session) -> None:
    """Check entity_timeline for every kind of entity within a time range."""
    for kind, value in (
        ("ip", "192.0.2.1"),
        ("user", "user0"),
        ("host", "node0"),
        ("process", "A"),
        ("domain", "d0.test"),
        ("url", "https://d0.test"),
        ("file_hash", f"{10:064x}"),
    ):
        keys = ("src_ip", "dst_ip") if kind == "ip" else (kind,)
        selected = [
            (d, e)
            for d, e in EVENTS
            if LOW <= e.time <= HIGH
            and any(e.observables.get(k, (None, ""))[0] == value for k in keys)
        ]
        pages(
            s,
            TypedQuery(
                "entity_timeline",
                kind=kind,
                value=value,
                time_from=LOW,
                time_to=HIGH,
                limit=ALL.max_rows // 2,
            ),
            selected,
        )


def groups(s: Session, query: TypedQuery, selected: Selection, scope: Scope = ALL) -> None:
    """Compare the counts of a field's values with the selected events.

    Raise AssertionError at the first difference.
    """
    counts: Counter[str] = Counter()
    marked = set()
    for _, e in selected:
        value, path = e.observables.get(query.field, (None, ""))
        if value is not None:
            counts[value] += 1
            if path in e.flagged or path.split(".")[0] in e.flagged:
                marked.add(value)
    values = sorted(counts)
    if query.tool == "top_values":
        values.sort(key=counts.__getitem__, reverse=True)
    result = s.reader.run(query, scope)
    cap = min(scope.max_rows, query.k or scope.max_rows)
    equal("Distinct values", result.total_matched, len(values))
    equal("Group truncation", result.truncated, len(values) > cap)
    equal("Groups", result.rows, [{"value": v, "count": counts[v]} for v in values[:cap]])
    equal(
        "Flagged values",
        result.flagged,
        [{"value"} if v in marked else set() for v in values[:cap]],
    )


def count_by(s: Session) -> None:
    """Check the counts, the order and the row limit of count_by."""
    groups(s, TypedQuery("count_by", field="process"), EVENTS, replace(ALL, max_rows=2))


def top_values(s: Session) -> None:
    """Check the counts, the order and the limits of top_values."""
    groups(s, TypedQuery("top_values", field="process", k=2), EVENTS)
    groups(s, TypedQuery("top_values", field="host"), EVENTS, replace(ALL, max_rows=2))


def flagged_markers(s: Session) -> None:
    """Check which values and selected fields the store reports as flagged."""
    groups(s, TypedQuery("count_by", field="host"), EVENTS)
    q = replace(SEARCH, fields=("message", "device.hostname"), limit=1)
    result = s.reader.run(q, ALL)
    equal(
        "Selected fields",
        result.rows[0]["event"],
        {"message": MESSAGE, "device": {"hostname": "NODE0."}},
    )
    equal(
        "Flagged paths of the selected fields", result.flagged, [{"event.message", "event.device"}]
    )


def read_untrusted(s: Session) -> None:
    """Check that read_untrusted returns text from an offset, and objects as JSON text."""
    q = TypedQuery("read_untrusted", field="message", event_id=EVENTS[0][1].hz_event_id, offset=1)
    result = s.reader.run(q, ALL)
    equal(
        "Slice", result.rows, [{"value": MESSAGE[1:], "chars": len(MESSAGE), "next_offset": None}]
    )
    equal("Flag on the slice", result.flagged, [{"value"}])
    for path in ("unmapped", "file.xattributes"):
        root = path.split(".")[0]
        event = next(e for _, e in EVENTS if path in e.flagged)
        expected = event.event[root] if path == root else event.event[root]["xattributes"]
        query = TypedQuery("read_untrusted", field=path, event_id=event.hz_event_id)
        try:
            result = s.reader.run(query, ALL)
        except ValueError as error:
            raise AssertionError(f"{path} expected JSON text, got a refusal.") from error
        equal(path, result.flagged, [{"value"}])
        (row,) = result.rows
        equal(path, json.loads(row["value"]), expected)
        equal(path, row["chars"], len(row["value"]))
        equal(path, row["next_offset"], None)


def deadline(s: Session) -> None:
    """Check that a search whose time is up raises TimeoutError."""
    try:
        s.reader.run(SEARCH, replace(ALL, max_seconds=0))
    except TimeoutError:
        return
    raise AssertionError("An expired search expected TimeoutError, got a result.")


def unflagged_field(s: Session) -> None:
    """Check that read_untrusted refuses a field that is not flagged."""
    event = next(e for _, e in EVENTS if "user" in e.event)
    try:
        s.reader.run(
            TypedQuery("read_untrusted", field="user.name", event_id=event.hz_event_id), ALL
        )
    except ValueError:
        return
    raise AssertionError("An unflagged user name expected a refusal, got a result.")


def combined(s: Session) -> None:
    """Check searches and counts that combine a dataset, a time range and two conditions."""
    selected = [
        (d, e)
        for d, e in EVENTS
        if d == DATASETS[0]
        and LOW <= e.time <= HIGH
        and "process" in e.observables
        and e.observables["host"][0] == "node1"
    ]
    q = replace(
        SEARCH,
        datasets=DATASETS[:1],
        time_from=LOW,
        time_to=HIGH,
        where=(Filter("process", "exists"), Filter("host", "eq", "node1")),
    )
    pages(s, q, selected)
    groups(s, replace(q, tool="count_by", field="process"), selected)
    groups(s, replace(q, tool="top_values", field="process"), selected)


def operator_check(
    condition: Filter, predicate: Callable[[str], bool], suffix: str = ""
) -> Callable[[Session], None]:
    """Return a check that a condition selects the events whose value passes predicate.

    The check is named after the field, the operator and the suffix. The name leaves out the field
    process.
    """

    def check(s: Session) -> None:
        chosen = [
            (d, e)
            for d, e in EVENTS
            if (value := e.observables.get(condition.field, (None, ""))[0]) is not None
            and predicate(value)
        ]
        for query in (SEARCH, replace(SEARCH, order="time_desc")):
            pages(s, replace(query, where=(condition,)), chosen)
        for group in (TypedQuery("count_by"), TypedQuery("top_values")):
            groups(s, replace(group, field="host", where=(condition,)), chosen)

    column = "" if condition.field == "process" else condition.field + "_"
    check.__name__ = "where_" + column + condition.op + suffix
    return check


TARGET = "B%_x"
OPERATORS = (
    operator_check(Filter("process", "eq", TARGET), lambda x: x == TARGET),
    operator_check(Filter("process", "ne", TARGET), lambda x: x != TARGET),
    operator_check(Filter("process", "in", ["A", "C"]), lambda x: x in {"A", "C"}),
    operator_check(Filter("process", "contains", "%_x"), lambda x: "%_x" in x),
    operator_check(Filter("process", "prefix", "B%"), lambda x: x.startswith("B%")),
    operator_check(Filter("process", "gt", TARGET), lambda x: x > TARGET),
    operator_check(Filter("process", "gte", TARGET), lambda x: x >= TARGET),
    operator_check(Filter("process", "lt", TARGET), lambda x: x < TARGET),
    operator_check(Filter("process", "lte", TARGET), lambda x: x <= TARGET),
    operator_check(Filter("process", "exists"), lambda x: True),
    operator_check(Filter("host", "prefix", "NODE1"), lambda x: x == "node1", "_case"),
    operator_check(Filter("host", "contains", "node1."), lambda x: "node1." in x, "_dot"),
    operator_check(Filter("user", "contains", "USER1"), lambda x: x == "user1", "_case"),
    operator_check(Filter("user", "contains", "user1 "), lambda x: "user1 " in x, "_space"),
    operator_check(Filter("dst_ip", "prefix", "2001:DB8"), lambda x: x == "2001:db8::3", "_case"),
    operator_check(Filter("dst_ip", "lt", "2001:DB9"), lambda x: x < "2001:db9", "_case"),
    operator_check(Filter("file_hash", "contains", "0B"), lambda x: x.endswith("0b"), "_case"),
    operator_check(Filter("file_hash", "ne", "unknown"), lambda x: x != "unknown"),
)
