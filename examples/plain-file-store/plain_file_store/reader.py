# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Scan the published batches on each call."""

import json
from contextlib import contextmanager
from datetime import datetime
from functools import lru_cache
from time import monotonic
from uuid import UUID

from hournull.ocsf import get_class
from hournull.packs.loading import COLUMNS
from hournull.store.contract import QueryResult, StoreSchema
from hournull.store.watchdog import call_deadline, check_deadline

from .selection import cut, get, marked, matches, names

INDEX = ("class_uid", "activity_id", "time", *COLUMNS)


@contextmanager
def time_limit(scope):
    """Limit the work inside to scope.max_seconds, or to an earlier deadline already set.

    Raise TimeoutError if the time is up at the start or at the end.
    """
    deadline = monotonic() + scope.max_seconds
    admitted = call_deadline.get()
    token = call_deadline.set(deadline if admitted is None else min(deadline, admitted))
    try:
        check_deadline()
        yield
        check_deadline()
    finally:
        call_deadline.reset(token)


def checked(items):
    """Yield each item. Raise TimeoutError once the deadline of the call has passed."""
    for item in items:
        check_deadline()
        yield item


def allows(grants, name):
    """Return whether the grants hold this name or the wildcard "*"."""
    return "*" in grants or name in grants


@lru_cache
def batch(path):
    """Return the events of one batch file with their time, class and searchable values.

    The result is cached, because a published file never changes.
    """
    events = json.loads(path.read_bytes())
    for e in checked(events):
        e["time"] = datetime.fromisoformat(e["time"])
        e["class"] = get_class(e["event"]["class_uid"]).name
        e["keys"] = {k: v for k, (v, _) in e["observables"].items()}
        e["keys"].update(
            time=e["time"], class_uid=e["event"]["class_uid"], activity_id=e["event"]["activity_id"]
        )
    return events


def result(rows, flags, cap, total=None):
    """Return at most cap rows with their flags. The total counts every row unless it is given."""
    return QueryResult(
        rows[:cap], len(rows) if total is None else total, len(rows) > cap, flags[:cap]
    )


def summary(events, datasets):
    """Return the datasets, classes, fields and time range of the events.

    Add the dataset of each event to the given set.
    """
    fields = {}
    times = []
    for e in checked(events):
        datasets.add(e["dataset"])
        times.append(e["time"])
        group = fields.setdefault(e["class"], dict.fromkeys(INDEX, False))
        for key, path in names(e["event"]):
            group[key] = group.get(key, False) or marked(e, path)
        for key, (_, path) in e["observables"].items():
            group[key] |= marked(e, path)
    return StoreSchema(
        tuple(sorted(datasets)),
        tuple(sorted(fields)),
        fields,
        min(times, default=None),
        max(times, default=None),
    )


def describe(info):
    """Return a store summary as the rows of describe_store."""
    rows = [dict(time_from=iso(info.time_from), time_to=iso(info.time_to))]
    rows.extend(dict(dataset=d) for d in info.datasets)
    for cls in info.classes:
        rows.append({"class": cls})
    for cls in info.classes:
        for field, flag in sorted(info.fields[cls].items()):
            rows.append({"class": cls, "field": field, "flagged": flag})
    return result(rows, [frozenset()] * len(rows), len(rows))


def iso(time):
    """Return a time as ISO 8601 text with microseconds, or None if there is no time."""
    return time.isoformat(timespec="microseconds") if time else None


class Reader:
    """Answers the search tools from the published files in one folder."""

    def __init__(self, root):
        self.root = root

    def events(self, scope):
        """Return the published events that the scope allows."""
        return [
            e
            for path in self.root.glob("*.events")
            for e in checked(batch(path))
            if allows(scope.datasets, e["dataset"]) and allows(scope.classes, e["class"])
        ]

    def contexts(self, scope):
        """Map each dataset that the scope allows to its context file."""
        return {
            bytes.fromhex(p.stem).decode(): p
            for p in checked(self.root.glob("*.context"))
            if allows(scope.datasets, bytes.fromhex(p.stem).decode())
        }

    def schema(self, scope):
        """Return the datasets, classes, fields and time range that the scope allows.

        Raise TimeoutError after scope.max_seconds.
        """
        with time_limit(scope):
            return summary(self.events(scope), set(self.contexts(scope)))

    def run(self, q, scope):
        """Answer one query within the scope.

        Raise ValueError if read_untrusted names no flagged text, and TimeoutError after
        scope.max_seconds.
        """
        with time_limit(scope):
            return self._run(q, scope)

    def _run(self, q, scope):
        """Choose the rows that answer a query. The caller sets the time limit."""
        cap = scope.max_rows
        if q.tool == "lookup_context":
            records = [
                r
                for path in sorted(self.contexts(scope).values())
                for r in checked(json.loads(path.read_bytes()))
            ]
            return context(records, q, cap)
        events = self.events(scope)
        if q.classes is not None:
            events = [e for e in checked(events) if e["class"] in q.classes]
        if q.tool == "describe_store":
            return describe(summary(events, set() if q.classes else set(self.contexts(scope))))
        if q.tool == "read_untrusted":
            for e in checked(events):
                if e["hz_event_id"] == str(q.event_id) and marked(e, q.field):
                    text = get(e["event"], q.field)
                    if isinstance(text, dict | list) and q.field.split(".")[-1] in {
                        "unmapped",
                        "xattributes",
                    }:
                        text = json.dumps(text, ensure_ascii=False, separators=(",", ":"))
                    if isinstance(text, str):
                        row = dict(value=text[q.offset :], chars=len(text), next_offset=None)
                        return result([row], [frozenset({"value"})], 1)
            raise ValueError(
                "No flagged text matches this event_id and field. "
                "Use the hz_event_id of a visible event and the path of a field "
                "that search_events marked with $untrusted."
            )
        events = [e for e in checked(events) if matches(e, q)]
        if q.tool in ("count_by", "top_values"):
            return groups(events, q, cap)
        return page(events, q, min(q.limit or cap, cap))


def page(events, q, cap):
    """Return one page of events in time order, starting after the query's cursor."""
    events.sort(key=lambda e: e["hz_event_id"])
    desc = q.order == "time_desc"
    events.sort(key=lambda e: e["time"], reverse=desc)
    rows, flags = [], []
    for e in checked(events):
        instant, uid = e["time"], e["hz_event_id"]
        if q.after:
            at, last = q.after
            if (instant == at and UUID(uid) <= last) or (instant > at if desc else instant < at):
                continue
        event = cut(e["event"], q.fields) if q.fields is not None else e["event"]
        rows.append(dict(hz_event_id=uid, dataset=e["dataset"], time=iso(instant), event=event))
        flags.append(frozenset("event." + f for f in e["flagged"] if get(event, f) is not None))
        if len(rows) > cap:
            break
    return result(rows, flags, cap, len(events))


def groups(events, q, cap):
    """Count the events for each value of a field.

    Sort the values in ascending order, or by count with the largest first for top_values.
    """
    counts, flags = {}, set()
    for e in checked(events):
        value = e["keys"].get(q.field)
        if value is not None:
            counts[value] = counts.get(value, 0) + 1
            if q.field in COLUMNS and marked(e, e["observables"][q.field][1]):
                flags.add(value)
    keys = sorted(counts)
    if q.tool == "top_values":
        keys.sort(key=counts.get, reverse=True)
        cap = min(q.k or cap, cap)
    rows = [
        dict(value=iso(k) if isinstance(k, datetime) else k, count=counts[k]) for k in checked(keys)
    ]
    return result(rows, [frozenset({"value"} if k in flags else ()) for k in checked(keys)], cap)


def context(records, q, cap):
    """Return the context records that match the query's kind and key in any letter case."""
    fields = {
        "service": ("name",),
        "asset": ("host", "ip"),
        "owner": ("team", "owner"),
        "change": ("service",),
    }
    rows, flags = [], []
    key = q.key.lower()
    for r in checked(records):
        if r["kind"] != q.kind and not (q.kind == "owner" and r["kind"] in ("service", "asset")):
            continue
        if not any(r[k] is not None and r[k].lower() == key for k in fields[q.kind]):
            continue
        if q.kind == "service":
            r["depended_on_by"] = sorted(
                x["name"]
                for x in checked(records)
                if x["kind"] == "service"
                and any(dep.lower() == key for dep in x["depends_on"] or [])
            )
        if r["time"]:
            r["time"] = iso(datetime.fromisoformat(r["time"]))
        rows.append(r)
    if q.kind == "change":
        rows.sort(key=lambda r: r["time"], reverse=True)
    total = len(rows)
    rows = rows[q.offset :]
    for r in rows:
        flags.append(
            frozenset(k for k, v in r.items() if isinstance(v, str | list) and k != "time")
        )
    return result(rows, flags, cap, total)
