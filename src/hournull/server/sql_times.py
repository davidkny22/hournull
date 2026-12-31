# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Refuse a time in SQL whose offset or time zone DuckDB would ignore."""

from sqlglot import exp

from . import budget
from .sql_trees import ignores_offset
from .validation import Refusal

# DuckDB reads the offset of a text only for these types.
_WITH_ZONE = frozenset({"TIMESTAMPTZ", "TIMESTAMPTZ_NS"})
_SEARCHES = frozenset({"contains", "starts_with", "ends_with", "strpos", "regexp_matches"})


def _is_event_text(node: exp.Expr) -> bool:
    """Return whether a value is a text read from an event's JSON."""
    return isinstance(node, exp.JSONExtractScalar) or (
        isinstance(node, exp.Anonymous) and node.name.lower() == "json_extract_string"
    )


def check_times(tree: exp.Expr) -> None:
    """Raise Refusal if a text in the query is a time with an offset or zone other than UTC.

    DuckDB drops the offset when it turns such a text into a TIMESTAMP, which is the type of the
    time column, so the query would name another moment. Two uses stay allowed: a direct cast to
    a type with a time zone, which reads the offset, and a comparison with text from an event.
    """
    harmless: set[int] = set()
    for node in tree.find_all(exp.Cast, exp.Predicate, exp.Anonymous):
        budget.check()
        if isinstance(node, exp.Cast):
            if node.args["to"].sql(dialect="duckdb").upper() in _WITH_ZONE:
                harmless.add(id(node.this.unnest()))
        elif isinstance(node, exp.Predicate) or node.name.lower() in _SEARCHES:
            values = [child.unnest() for child in node.iter_expressions()]
            others = [value for value in values if not isinstance(value, exp.Literal)]
            if others and all(_is_event_text(value) for value in others):
                harmless.update(id(value) for value in values)
    texts = [
        literal.this
        for literal in tree.find_all(exp.Literal)
        if literal.is_string and id(literal) not in harmless
    ]
    if texts and ignores_offset(texts):
        raise Refusal(
            "Write the times in UTC, such as '2026-01-31T09:00:00Z'. DuckDB ignores any other "
            "offset or time zone in a text that it reads as a time. To find such a text in the "
            "logs, compare it directly with event->>'$.path'."
        )
