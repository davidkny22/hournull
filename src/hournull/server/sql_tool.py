# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Expose scoped SQL alongside the typed tools."""

from time import monotonic
from typing import cast

from hournull.config.schema import Scope
from hournull.store.catalog import CONTEXT_COLUMNS, EVENT_COLUMNS
from hournull.store.contract import ReadHandle, Row, SQLReadHandle

from .results import prepare
from .sql_checker import check_sql
from .validation import ParameterError, Refusal

DESCRIPTION = (
    f"Run one DuckDB SELECT on events({', '.join(EVENT_COLUMNS)}) "
    f"or context({', '.join(CONTEXT_COLUMNS)}). "
    "time is UTC. event holds the whole OCSF event as JSON. "
    "Use event->>'$.http_request.user_agent'."
)


def offered(scope: Scope, capabilities: frozenset[str]) -> bool:
    """Return whether the scope allows SQL and the store supports it."""
    return scope.sql and "sql" in capabilities


def descriptor(scope: Scope) -> Row:
    """Return the MCP description of the SQL tool."""
    tool: Row = {
        "name": "sql",
        "description": DESCRIPTION,
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Supply one read-only query."}
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    }
    if scope.raise_claude_code_limit:
        tool["_meta"] = {"anthropic/maxResultSizeChars": scope.max_bytes}
    return tool


def execute(
    reader: ReadHandle, scope: Scope, capabilities: frozenset[str], arguments: Row, deadline: float
) -> Row:
    """Run a SQL call and return its result as one MCP text item.

    Raise Refusal if the tool or the query is not allowed, ParameterError for wrong arguments and
    TimeoutError after the deadline.
    """
    if not offered(scope, capabilities):
        raise Refusal("SQL is unavailable. Use a listed tool such as search_events.")
    if (
        not isinstance(arguments, dict)
        or set(arguments) != {"query"}
        or not isinstance(arguments["query"], str)
    ):
        raise ParameterError("Supply only query as a SQL string.")
    sql = check_sql(arguments["query"], scope.max_rows)
    if monotonic() >= deadline:
        raise TimeoutError
    result = cast(SQLReadHandle, reader).run_sql(sql, scope)
    return prepare(result, None, scope)
