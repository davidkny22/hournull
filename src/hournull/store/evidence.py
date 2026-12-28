# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find evidence in the scoped event and context views."""

import re

import duckdb

from hournull.evidence import address, occurs
from hournull.values import normalize_item


def _candidates(value: str, kind: str) -> tuple[str, list[str]]:
    """Return a condition that keeps every event that may hold the value, and its parameters."""
    key = normalize_item(kind, value).casefold()
    # DuckDB lower and Python casefold agree on ASCII. Keep non-ASCII rows
    # and escaped Unicode, including escapes inside embedded JSON documents.
    clauses = [r"regexp_matches(event, '\\u[0-9a-fA-F]{4}')"]
    # Folding cannot turn a non-ASCII character into an IPv4 digit or dot.
    if not (kind in {"ip_set", "ordered_list"} and address(key) and ":" not in key):
        clauses.append("strlen(event) != length(event)")
    params = []
    if key.isascii():
        clauses.append("contains(lower(event), ?)")
        params.append(key)
    if any(c in key for c in '"\\/') or any(ord(c) < 32 for c in key):
        clauses.append("contains(event, chr(92))")
    if kind in {"ordered_list", "ip_set"} and address(key):
        # IPv6, including mapped IPv4, need not share any digit with the key.
        # Uncompressed addresses have at least six colons, even with an IPv4 tail.
        clauses.append("regexp_matches(event, '::|(:[0-9a-fA-F]{1,4}){5}:')")
    if re.fullmatch(r"-?(?:[0-9]+(?:[.][0-9]+)?(?:e[+-]?[0-9]+)?|inf)", key):
        # Decimal and exponent notation can change when a number is decoded.
        clauses.append("regexp_matches(event, '[0-9][.eE]')")
    return " OR ".join(clauses), params


def exists(db: duckdb.DuckDBPyConnection, value: str, kind: str) -> bool:
    """Return whether the value of an answer occurs in the `events` or `context` view.

    Raise ValueError if the value does not fit its kind.
    """
    where, params = _candidates(value, kind)
    events = "SELECT event FROM events WHERE " + where  # noqa: S608  Only fixed predicates enter SQL.
    for query, args in ((events, params), ("SELECT * FROM context", [])):
        result = db.execute(query, args)
        while batch := result.fetchmany():
            if occurs(value, kind, batch):
                return True
    return False
