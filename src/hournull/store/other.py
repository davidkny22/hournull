# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Describe the store and retrieve context records."""

import duckdb

from hournull.packs.transforms import short_host

from .contract import QueryResult, Row, StoreSchema, TypedQuery
from .forms import iso


def describe(schema: StoreSchema) -> QueryResult:
    """Return a schema as the rows of describe_store."""
    rows: list[Row] = [
        {
            "time_from": iso(schema.time_from) if schema.time_from else None,
            "time_to": iso(schema.time_to) if schema.time_to else None,
        }
    ]
    rows.extend({"dataset": name} for name in schema.datasets)
    rows.extend({"class": name} for name in schema.classes)
    for name in schema.classes:
        rows.extend(
            {"class": name, "field": key, "flagged": flag}
            for key, flag in sorted(schema.fields[name].items())
        )
    return QueryResult(rows, len(rows), False, [frozenset() for _ in rows])


def lookup(db: duckdb.DuckDBPyConnection, q: TypedQuery, cap: int) -> QueryResult:
    """Return up to `cap` context records for a lookup_context query, newest first."""
    # Both count and row_number return signed 64-bit integers.
    offset = min(q.offset, 2**63 - 1)
    result = db.execute(
        """
        SELECT *,count(*) OVER () AS matches, row_number() OVER ordering AS position,
            CASE WHEN $3='service' THEN
                (SELECT list(name ORDER BY name) FROM context
                 WHERE kind='service'
                   AND list_contains(
                       list_transform(depends_on, lambda name: lower(name)), lower($1)))
            END AS depended_on_by
        FROM context WHERE CASE $3
            WHEN 'asset' THEN kind='asset' AND (lower(host)=lower($1) OR lower(ip)=lower($1)
                -- The search tools give the first part of a name. Two full names have to agree.
                OR (NOT (contains(host,'.') AND contains($1,'.'))
                    AND NOT regexp_matches(host,'^([0-9]+[.]){3}[0-9]+$')
                    AND lower(split_part(host,'.',1))=lower($5)))
            WHEN 'owner' THEN kind IN ('service','asset')
                AND (lower(owner)=lower($1) OR lower(team)=lower($1))
            WHEN 'service' THEN kind='service' AND lower(name)=lower($1)
            WHEN 'change' THEN kind='change' AND lower(service)=lower($1)
        END
        WINDOW ordering AS (ORDER BY "time" DESC,kind,name,host,ip,service,summary,author,
                            owner,team,role,depends_on,hosts)
        QUALIFY position - $4 BETWEEN 1 AND $2 OR ($4 >= matches AND position = 1)
        ORDER BY position
        """,
        [q.key, cap + 1, q.kind, offset, short_host(q.key)],
    )
    keys = [x[0] for x in result.description]
    data = result.fetchall()
    rows = []
    flags = []
    total = 0
    for values in data[:cap]:
        row = dict(zip(keys, values, strict=True))
        total = row.pop("matches")
        # An exhausted page retains one row only to report the full match count.
        if row.pop("position") <= q.offset:
            break
        if q.kind != "service":
            del row["depended_on_by"]
        elif row["depended_on_by"] is None:
            row["depended_on_by"] = []
        flags.append(frozenset(k for k, v in row.items() if isinstance(v, str | list)))
        if row["time"] is not None:
            row["time"] = iso(row["time"])
        rows.append(row)
    return QueryResult(rows, total, len(data) > cap, flags)
