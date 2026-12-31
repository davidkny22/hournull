# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Parse one read query and generate the statement for the scoped database."""

import json
import logging
import re
from contextvars import ContextVar
from importlib.resources import files
from typing import Any, ClassVar

from sqlglot import ErrorLevel, exp
from sqlglot.dialects.duckdb import DuckDB
from sqlglot.errors import TokenError
from sqlglot.generators.duckdb import DuckDBGenerator
from sqlglot.parsers.duckdb import DuckDBParser

from hournull.store.contract import ValidatedSQL

from . import budget
from .sql_times import check_times
from .sql_trees import TOO_LARGE, equivalent
from .validation import Refusal

_POLICY = json.loads(files(__package__).joinpath("sql_policy.json").read_bytes())
_NODES = frozenset(_POLICY["nodes"])
_FUNCTIONS = frozenset(_POLICY["functions"])
_ROOTS = (exp.Select, exp.Union, exp.Intersect, exp.Except)
# Python's garbage collector stops every thread while a query is split into tokens, and longer for a
# longer query. At this length, that can already take more than a second.
_MOST_CHARACTERS = 1_000_000
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


# SQLGlot can quote raw input in warnings about commands and JSON paths.
_CHECKING = ContextVar("checking_sql", default=False)


def _keep_log(record: logging.LogRecord) -> bool:
    return record.levelno != logging.WARNING or not _CHECKING.get()


logging.getLogger("sqlglot").addFilter(_keep_log)


class _QueryText(str):
    # The tokenizer scans by index, including inside a single long literal.
    def __getitem__(self, index: Any) -> str:
        budget.check()
        return super().__getitem__(index)


class _Generator(DuckDBGenerator):
    def sql(
        self, expression: str | exp.Expr | None, key: str | None = None, comment: bool = True
    ) -> str:
        budget.check()
        return super().sql(expression, key, comment)


class _Parser(DuckDBParser):
    def _advance(self, times: int = 1) -> None:
        budget.check()
        super()._advance(times)

    # Keep the submitted name instead of merging synonyms such as len and length.
    # Only syntax with its own grammar needs a dedicated parser.
    FUNCTIONS: ClassVar[dict[str, Any]] = {}
    FUNCTION_PARSERS: ClassVar[dict[str, Any]] = {
        k: v
        for k, v in DuckDBParser.FUNCTION_PARSERS.items()
        if k in {"CAST", "TRY_CAST", "EXTRACT", "TRIM", "SUBSTRING"}
    }
    NO_PAREN_FUNCTION_PARSERS: ClassVar[dict[str, Any]] = {
        "CASE": DuckDBParser.NO_PAREN_FUNCTION_PARSERS["CASE"]
    }


def _parse(text: str) -> exp.Expr:
    budget.check()
    try:
        tokens = DuckDB().tokenize(_QueryText(text))
    except TokenError as error:
        # SQLGlot wraps exceptions raised while reading characters.
        if isinstance(error.__cause__, TimeoutError | budget.CancelledCall):
            raise error.__cause__ from None
        raise
    budget.check()
    statements = _Parser(dialect="duckdb", error_level=ErrorLevel.RAISE).parse(tokens, text)
    if len(statements) != 1 or not isinstance(statements[0], _ROOTS):
        raise Refusal("Use one SELECT or a set operation on SELECT queries.")
    return statements[0]


def _check(node: exp.Expr, names: set[str]) -> None:
    """Raise Refusal if the tree uses anything that is not allowed. Quote its names in place."""
    budget.check()
    if isinstance(node, exp.Trim) and node.args.get("position") == "BOTH":
        raise Refusal("Use trim(value, characters) instead of trim(both ...).")
    if (
        isinstance(node, exp.Anonymous)
        and node.name.lower() == "string_agg"
        and any(isinstance(arg, exp.Distinct) for arg in node.expressions)
    ):
        raise Refusal("Use SELECT DISTINCT in a subquery before string_agg.")
    if node.key not in _NODES:
        raise Refusal(f"Unsupported SQL construct {node.key}. Use a plain SELECT.")
    if isinstance(node, exp.Table) and (
        not isinstance(node.this, exp.Identifier)
        or node.args.get("db") is not None
        or node.args.get("catalog") is not None
        or node.name.translate(_ASCII_LOWER) not in names
    ):
        raise Refusal(
            "Invalid table source. Use events, context or a visible CTE without a schema."
        )
    if isinstance(node, exp.Anonymous) and node.name.translate(_ASCII_LOWER) not in _FUNCTIONS:
        raise Refusal(f"Function {node.name!r} is unavailable. Use an allowed SQL function.")
    if isinstance(node, exp.Var) and not re.fullmatch("[a-zA-Z_]+", node.name):
        raise Refusal("Invalid SQL unit. Use a time unit such as DAY.")
    if isinstance(node, exp.Identifier) and not isinstance(node.parent, exp.Anonymous):
        node.set("quoted", True)
    if isinstance(node, exp.With):
        if node.args.get("recursive"):
            raise Refusal("Recursive queries are unavailable. Use a nonrecursive CTE.")
        if any(
            key not in {"expressions", "recursive"} and value for key, value in node.args.items()
        ):
            raise Refusal("Unsupported WITH clause. Use plain nonrecursive CTEs.")
        visible = names.copy()
        for cte in node.expressions:
            _check(cte, visible)
            visible.add(cte.alias.translate(_ASCII_LOWER))
        return
    clause = node.args.get("with_")
    if clause is not None:
        _check(clause, names)
        names = names.union(c.alias.translate(_ASCII_LOWER) for c in clause.expressions)
    for child in node.iter_expressions():
        if child is not clause:
            _check(child, names)


def check_sql(query: str, max_rows: int) -> ValidatedSQL:
    """Check a query and return the statement to run, which asks for one row more than max_rows.

    Raise Refusal unless the query is one SELECT, or SELECTs joined by a set operation, and uses
    only allowed tables, functions and syntax.
    """
    token = _CHECKING.set(True)
    try:
        if "\x00" in query:
            raise Refusal("Remove null characters from the query.")
        if len(query) > _MOST_CHARACTERS:
            raise Refusal(TOO_LARGE)
        tree = _parse(query)
        _check(tree, {"events", "context"})
        check_times(tree)
        budget.check()
        dialect = DuckDB()
        dialect.generator_class = _Generator
        generated = tree.sql(
            dialect=dialect,
            comments=False,
            normalize_functions=False,
            unsupported_level=ErrorLevel.RAISE,
        )
        if not equivalent(tree, _parse(generated), query, generated):
            if tree.find(exp.Interval):
                raise Refusal(
                    "The SQL changed during formatting. Write an interval as INTERVAL 1 HOUR."
                )
            if tree.find(exp.JSONExtract, exp.JSONExtractScalar):
                raise Refusal(
                    "The SQL changed during formatting. Put parentheses around the JSON "
                    "expression and use a plain path such as event->>'$.answers[0].rdata'."
                )
            raise Refusal("The SQL changed during formatting. Simplify the query.")
        return ValidatedSQL(f"SELECT * FROM ({generated}) LIMIT {max_rows + 1}")  # noqa: S608
    except (Refusal, TimeoutError, budget.CancelledCall):
        raise
    except Exception:
        raise Refusal("Cannot parse this SQL. Use one DuckDB SELECT query.") from None
    finally:
        _CHECKING.reset(token)
