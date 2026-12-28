# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run typed event queries with bound values and a stable page boundary."""

import json
from datetime import datetime
from typing import Any

import duckdb

from hournull.ocsf import get_class
from hournull.packs.loading import COLUMNS
from hournull.packs.observables import partial

from .contract import Filter, Markers, QueryResult, Row, TypedQuery
from .forms import INDEXED, OBSERVABLES, iso, stored_form
from .projection import project, untrusted


def _column(name: str) -> str:
    if name not in INDEXED:
        raise ValueError("Unknown indexed column.")
    return f'"{name}"'


def _key(name: str, value: Any) -> Any:
    if name not in OBSERVABLES:
        return value
    key = stored_form(name, value)
    if key is None and name in ("src_ip", "dst_ip", "file_hash"):
        return partial(COLUMNS[name], value)
    return key


def _condition(f: Filter, args: list[Any]) -> str:
    col = _column(f.field)
    if f.op == "exists":
        return col + " IS NOT NULL"
    if f.op == "in":
        args.append([_key(f.field, x) for x in f.value])
        return f"list_contains(?, {col})"
    value = f.value
    if f.op in ("contains", "prefix"):
        value = partial(COLUMNS.get(f.field), value)
    else:
        value = _key(f.field, value)
    args.append(value)
    if f.op == "contains":
        return f"contains({col}, ?)"
    if f.op == "prefix":
        return f"starts_with({col}, ?)"
    op = {"eq": "=", "ne": "<>", "gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[f.op]
    return f"{col} {op} ?"


def _where(q: TypedQuery, args: list[Any]) -> str:
    clauses = ["true"]
    if q.classes is not None:
        ids = []
        for name in q.classes:
            cls = get_class(name)
            if cls is None:
                raise ValueError("Unknown class.")
            ids.append(cls.uid)
        clauses.append("list_contains(?,class_uid)")
        args.append(ids)
    if q.datasets is not None:
        clauses.append("list_contains(?,dataset)")
        args.append(list(q.datasets))
    for op, instant in ((">=", q.time_from), ("<=", q.time_to)):
        if instant is not None:
            clauses.append(f'"time" {op} ?')
            args.append(instant)
    clauses.extend(_condition(f, args) for f in q.where)
    if q.tool == "entity_timeline":
        keys = ("src_ip", "dst_ip") if q.kind == "ip" else (q.kind,)
        clauses.append(
            "(" + " OR ".join(_condition(Filter(k, "eq", q.value), args) for k in keys) + ")"
        )
    return " AND ".join(clauses)


def _groups(
    db: duckdb.DuckDBPyConnection, q: TypedQuery, source: str, args: list[Any], cap: int
) -> QueryResult:
    """Count the events for each value of a column, for count_by and top_values."""
    col = _column(q.field)
    flag = "false"
    if q.field in OBSERVABLES:
        flag = """bool_or(len(list_filter(flagged, lambda f:
                observed[?] = f OR starts_with(observed[?], f || '.'))) > 0)"""
        args = [q.field, q.field, *args]
    order = "2 DESC, 1" if q.tool == "top_values" else "1"
    if q.tool == "top_values" and q.k is not None:
        cap = min(cap, q.k)
    data = db.execute(
        f"""SELECT {col}, count(*), {flag}, count(*) OVER ()
                       {source} AND {col} IS NOT NULL GROUP BY 1 ORDER BY {order} LIMIT ?""",
        [*args, cap + 1],
    ).fetchall()
    rows = [
        {"value": iso(v) if isinstance(v, datetime) else v, "count": n} for v, n, _, _ in data[:cap]
    ]
    flags = [frozenset(["value"] if marked else []) for _, _, marked, _ in data[:cap]]
    return QueryResult(rows, data[0][3] if data else 0, len(data) > cap, flags)


def events(db: duckdb.DuckDBPyConnection, q: TypedQuery, cap: int) -> QueryResult:
    """Run a query on events and return at most `cap` rows.

    Raise ValueError if the query names an unknown event, class or column.
    """
    if q.tool == "read_untrusted":
        data = db.execute(
            "SELECT event, flagged FROM events WHERE hz_event_id=?", [q.event_id]
        ).fetchone()
        if data is None:
            raise ValueError("Unknown event.")
        row = untrusted(json.loads(data[0]), data[1], q.field, q.offset)
        return QueryResult([row], 1, False, [frozenset({"value"})])
    args: list[Any] = []
    source = "FROM event_parts WHERE " + _where(q, args)
    if q.tool in ("count_by", "top_values"):
        return _groups(db, q, source, args, cap)
    if q.limit is not None:
        cap = min(q.limit, cap)
    if cap <= 0:
        raise ValueError("The limit must be positive.")
    count = db.execute("SELECT count(*) " + source, args).fetchone()
    if count is None:
        raise RuntimeError("The event count is missing.")
    desc = q.tool == "search_events" and q.order == "time_desc"
    if q.after is not None:
        instant, event_id = q.after
        cmp = "<" if desc else ">"
        source += f' AND ("time" {cmp} ? OR ("time" = ? AND hz_event_id > ?))'
        args.extend((instant, instant, event_id))
    direction = "DESC" if desc else "ASC"
    page = db.execute(
        f"""SELECT hz_event_id,dataset,"time",event,flagged {source}
                     ORDER BY "time" {direction},hz_event_id ASC LIMIT ?""",
        [*args, cap + 1],
    ).fetchall()
    rows: list[Row] = []
    flags: list[Markers] = []
    for uid, dataset, instant, raw, marked in page[:cap]:
        event, markers = project(json.loads(raw), q.fields, marked)
        rows.append(
            {"hz_event_id": str(uid), "dataset": dataset, "time": iso(instant), "event": event}
        )
        flags.append(markers)
    more = len(page) > cap
    return QueryResult(rows, count[0], more, flags)
