# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check what a store reports about its fields, and that scopes and queries limit results."""

from dataclasses import replace

from hournull.config.schema import Scope
from hournull.ocsf import get_class
from hournull.store.contract import Row, TypedQuery

from .fixture import ALL, CLASSES, DATASETS, EVENTS, INDEX
from .queries import SEARCH, Selection, groups, pages
from .session import Session, equal


def subset(name: str) -> Selection:
    """Return the test events of one class with their datasets."""
    cls = get_class(name)
    if cls is None:
        raise ValueError("Unknown fixture class.")
    return [(d, e) for d, e in EVENTS if e.event["class_uid"] == cls.uid]


def class_scope(s: Session) -> None:
    """Check that a scope with one class hides the others."""
    scope = Scope(("*",), CLASSES[:1])
    pages(s, SEARCH, subset(CLASSES[0]), scope)
    equal("Visible classes", s.reader.schema(scope).classes, scope.classes)


def dataset_scope(s: Session) -> None:
    """Check that a scope with one dataset hides the others, and an empty scope hides all."""
    scope = Scope(DATASETS[:1], ("*",))
    pages(s, SEARCH, [(d, e) for d, e in EVENTS if d in scope.datasets], scope)
    pages(s, SEARCH, [], Scope())
    equal("Visible datasets", s.reader.schema(scope).datasets, scope.datasets)


def selections(s: Session) -> None:
    """Check that the classes and datasets of a query both limit its result."""
    q = replace(SEARCH, classes=CLASSES[:1], datasets=DATASETS[1:])
    pages(s, q, [(d, e) for d, e in subset(CLASSES[0]) if d in DATASETS[1:]])


def scoped_tools(s: Session) -> None:
    """Check that the scope limits counts, timelines and read_untrusted."""
    scope = Scope(DATASETS[:1], CLASSES[:1])
    allowed = [(d, e) for d, e in subset(CLASSES[0]) if d in scope.datasets]
    for query in (TypedQuery("count_by", field="host"), TypedQuery("top_values", field="host")):
        groups(s, query, allowed, scope)
    timeline = TypedQuery("entity_timeline", kind="host", value="node0")
    pages(s, timeline, [(d, e) for d, e in allowed if e.observables["host"][0] == "node0"], scope)
    address = "192.0.2.1"
    # A quarter of the default page splits the restricted matches across pages.
    ip = TypedQuery("entity_timeline", kind="ip", value=address, limit=scope.max_rows // 4)
    matches = [
        (d, e)
        for d, e in allowed
        if any(e.observables[k][0] == address for k in ("src_ip", "dst_ip"))
    ]
    pages(s, ip, matches, scope)
    # Vary one grant at a time while keeping the other grant satisfied.
    for dataset, cls in ((DATASETS[1], CLASSES[0]), (DATASETS[0], CLASSES[1])):
        hidden = next(e for d, e in subset(cls) if d == dataset)
        query_text = TypedQuery("read_untrusted", field="message", event_id=hidden.hz_event_id)
        try:
            s.reader.run(query_text, scope)
        except ValueError:
            continue
        raise AssertionError(f"{dataset}/{cls} expected a refusal, got a result.")


def fields(name: str) -> dict[str, bool]:
    """Return the fields expected for one class, and whether each is ever flagged."""
    result = dict.fromkeys(INDEX, False)

    def collect(path: str, value: object, flagged: bool) -> None:
        if path in ("unmapped", "file.xattributes"):
            result[path] = True
            return
        result[path] = result.get(path, False) or flagged
        if isinstance(value, dict):
            for key, child in value.items():
                collect(f"{path}.{key}", child, flagged)
        elif isinstance(value, list):
            for member in value:
                collect(f"{path}.0", member, flagged)

    for _, e in subset(name):
        for key, value in e.event.items():
            collect(key, value, key in e.flagged)
        if "device" in e.flagged:
            result["host"] = True
    return result


def schema(s: Session) -> None:
    """Check the datasets, classes, time range and fields that the store reports."""
    info = s.reader.schema(ALL)
    equal("Datasets", set(info.datasets), set(DATASETS))
    equal("Classes", set(info.classes), set(CLASSES))
    times = [e.time for _, e in EVENTS]
    equal("Time range", (info.time_from, info.time_to), (min(times), max(times)))
    for name in CLASSES:
        equal(name, info.fields[name], fields(name))


def describe_store(s: Session) -> None:
    """Check that describe_store returns every row, even past the row limit."""
    name = CLASSES[0]
    times = [e.time for _, e in subset(name)]
    result = s.reader.run(TypedQuery("describe_store", classes=(name,)), replace(ALL, max_rows=1))
    equal("Start", result.rows[0]["time_from"], min(times).isoformat(timespec="microseconds"))
    equal("End", result.rows[0]["time_to"], max(times).isoformat(timespec="microseconds"))
    rows: list[Row] = [{"dataset": d} for d in DATASETS] + [{"class": name}]
    rows.extend({"class": name, "field": k, "flagged": v} for k, v in fields(name).items())
    equal("Description length", len(result.rows), len(rows) + 1)
    for row in rows:
        equal(str(row), row in result.rows, True)
