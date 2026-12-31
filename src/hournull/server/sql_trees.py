# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Ask DuckDB how it reads a query or a text, without running the query."""

import json
import re
from functools import cache, lru_cache
from typing import Any, cast

import duckdb
from sqlglot import exp

from hournull.config.schema import Scope

from . import budget
from .validation import Refusal

# json.loads stops every thread of the server until it has read a whole tree. That takes about half
# a second at this many characters. The length of the query does not tell how large DuckDB's tree
# gets, since `CASE x WHEN` holds a copy of x in each branch.
_MOST_JSON = 20_000_000
TOO_LARGE = "The query is too large or too complex to check in time. Split it into several queries."


@cache
def _parser() -> duckdb.DuckDBPyConnection:
    db = duckdb.connect()
    db.execute("SET GLOBAL TimeZone='UTC'")
    db.execute("SET allowed_paths=[]")
    db.execute("SET temp_directory=''")
    db.execute("SET memory_limit=?", [Scope().max_memory])
    db.execute("SET max_temp_directory_size='0B'")
    db.execute("SET enable_external_access=false")
    db.execute("SET autoinstall_known_extensions=false")
    db.execute("SET autoload_known_extensions=false")
    db.execute("SET lock_configuration=true")
    return db


@lru_cache
def _canonical_type(name: str) -> str:
    with _parser().cursor() as db:
        return str(db.sqltype(name))


def _type(node: dict[str, Any]) -> dict[str, Any]:
    name = node["type_name"]
    children = node.get("children", [])
    if children:
        if not all(
            child.get("class") == "CONSTANT"
            and child.get("literal", {}).get("kind") == "INTEGER"
            and re.fullmatch("[0-9]+", child["literal"]["text"])
            for child in children
        ):
            return node
        name += "(" + ",".join(child["literal"]["text"] for child in children) + ")"
    try:
        canonical = _canonical_type(name)
    except duckdb.Error:
        return node
    return {**node, "type_name": canonical, "qualified_name": {"path": [canonical]}, "children": []}


def _normalize(node: Any) -> Any:
    """Return a DuckDB tree without the differences that formatting a query may cause."""
    budget.check()
    if isinstance(node, list):
        return [_normalize(x) for x in node]
    if not isinstance(node, dict):
        return node
    node = {
        k: _normalize(v)
        for k, v in node.items()
        if k not in ("query_location", "query_location_length")
    }
    # The locked database uses DuckDB's default of NULLS LAST in both directions.
    if node.get("null_order") == "ORDER_DEFAULT":
        node["null_order"] = "NULLS LAST"
    if node.get("class") == "TYPE" and not node.get("schema") and not node.get("catalog"):
        node = _type(node)
    # Integer interval literals acquire quotes during SQL generation. DuckDB
    # casts either spelling to DOUBLE before converting it to the interval unit.
    if node.get("class") == "CAST" and node.get("type_expr", {}).get("type_name") == "DOUBLE":
        child = node.get("child", {})
        literal = child.get("literal", {})
        if literal.get("kind") == "INTEGER":
            literal["kind"] = "STRING"
    if node.get("type") == "OPERATOR_NOT":
        (child,) = node["children"]
        if child["type"] == "OPERATOR_IS_NULL":
            return {**child, "type": "OPERATOR_IS_NOT_NULL", "alias": node["alias"]}
    # DuckDB represents the single arrow as a lambda until binding.
    if node.get("syntax_type") == "SINGLE_ARROW":
        path = node["expr"]
    elif node.get("function_name") == "->>" and node.get("is_operator"):
        path = node["arguments"][1]["expression"]
    else:
        return node
    literal = path.get("literal", {})
    if literal.get("kind") == "STRING" and re.fullmatch("[a-zA-Z_][a-zA-Z_0-9]*", literal["text"]):
        literal["text"] = "$." + literal["text"]
    return node


def _bare(tree: exp.Expr) -> exp.Expr:
    """Return a SQLGlot tree without parentheses and with DuckDB's own names for types."""
    budget.check()
    # Work from the leaves up. Setting one element renumbers its entire list.
    for key, value in tuple(tree.args.items()):
        if isinstance(value, list):
            tree.set(key, [_bare(x) if isinstance(x, exp.Expr) else x for x in value])
        elif isinstance(value, exp.Expr):
            tree.set(key, _bare(value))
    if isinstance(tree, exp.Paren):
        return cast(exp.Expr, tree.this)
    if isinstance(tree, exp.DataType):
        try:
            name = _canonical_type(tree.sql(dialect="duckdb"))
            return exp.DataType(
                this=exp.DType.USERDEFINED, kind=exp.to_identifier(name, quoted=True)
            )
        except duckdb.Error:
            pass
    return tree


def _duckdb_tree(query: str) -> dict[str, Any]:
    """Return DuckDB's own parse tree of a query. Raise Refusal when it is too large to read."""
    # Nothing can interrupt either step, so look at the time after each.
    try:
        with _parser().cursor() as db:
            row = db.execute("SELECT json_serialize_sql(?::VARCHAR)", [query]).fetchone()
    except duckdb.OutOfMemoryException:
        raise Refusal(TOO_LARGE) from None
    budget.check()
    if row and len(row[0]) > _MOST_JSON:
        raise Refusal(TOO_LARGE)
    tree: dict[str, Any] = json.loads(row[0]) if row else {"error": True}
    # DuckDB raises the error above or returns it in place of the tree.
    if tree.get("error_type") == "out of memory":
        raise Refusal(TOO_LARGE)
    budget.check()
    return tree


def ignores_offset(texts: list[str]) -> bool:
    """Return whether one of these texts loses an offset or time zone as a TIMESTAMP."""
    with _parser().cursor() as db:
        row = db.execute(
            "SELECT bool_or(plain IS DISTINCT FROM exact) FROM ("
            "SELECT TRY_CAST(t AS TIMESTAMP) plain, TRY_CAST(t AS TIMESTAMPTZ)::TIMESTAMP exact "
            "FROM unnest(?::VARCHAR[]) texts(t))",
            [texts],
        ).fetchone()
    return bool(row and row[0])


def equivalent(tree: exp.Expr, again: exp.Expr, query: str, generated: str) -> bool:
    """Return whether two queries parse to equal trees in both SQLGlot and DuckDB.

    `tree` and `again` are the SQLGlot trees of `query` and `generated`. This changes both trees.
    """
    if _bare(tree) != _bare(again):
        return False
    budget.check()
    first, second = _duckdb_tree(query), _duckdb_tree(generated)
    return not first["error"] and not second["error"] and _normalize(first) == _normalize(second)
