# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

# ruff: noqa: S608
"""Check admitted sources and function calls in DuckDB's own syntax tree."""

import json

from .test_sql import corpus


def parsed(db, query):
    """Return DuckDB's own syntax tree of a query."""
    result = json.loads(db.execute("SELECT json_serialize_sql(?::VARCHAR)", [query]).fetchone()[0])
    assert not result["error"], query
    assert len(result["statements"]) == 1, query
    return result["statements"][0]["node"]


def functions(node):
    """Return the names of all functions in a tree."""
    if isinstance(node, list):
        return set().union(*(functions(child) for child in node))
    if not isinstance(node, dict):
        return set()
    names = {node["function_name"]} if node.get("class") == "FUNCTION" else set()
    return names | set().union(*(functions(child) for child in node.values()))


def kinds(node):
    """Return the types of all nodes in a tree."""
    if isinstance(node, list):
        return set().union(*(kinds(child) for child in node))
    if not isinstance(node, dict):
        return set()
    names = {node["type"]} if "type" in node else set()
    return names | set().union(*(kinds(child) for child in node.values()))


def allowed_functions(db):
    """Return the functions and node types that the sample queries use."""
    # These fixtures are independent examples of the permitted functions and syntax.
    queries = ["SELECT " + expression + " FROM events" for expression in corpus("functions")]
    queries += corpus("ordinary")
    queries += [
        "SELECT INTERVAL 1 DAY",
        "SELECT [1,2]",
        "SELECT 1 || 2",
        "SELECT 1 WHERE 1 <> 2 AND 1 < 2 OR 3 >= 4",
    ]
    trees = [parsed(db, query) for query in queries]
    return (
        set().union(*(functions(tree) for tree in trees)),
        set().union(*(kinds(tree) for tree in trees)),
    )


def check(node, permitted_functions, sources=frozenset({"events", "context"})):
    """Fail if a tree uses a function, a node type or a table that is not allowed."""
    if isinstance(node, list):
        for child in node:
            check(child, permitted_functions, sources)
        return
    if not isinstance(node, dict):
        return
    allowed_calls, allowed_kinds = permitted_functions
    kind = node.get("type")
    if kind is not None:
        assert kind in allowed_kinds, node
    assert kind not in {"TABLE_FUNCTION", "PIVOT", "RECURSIVE_CTE_NODE"}, node
    if kind == "BASE_TABLE":
        assert not node["schema_name"] and not node["catalog_name"], node
        name = node["table_name"].translate(
            str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
        )
        assert name in sources, node
    if node.get("class") == "FUNCTION":
        assert node["function_name"] in allowed_calls, node
        assert not node.get("schema") and not node.get("catalog"), node
    for entry in node.get("cte_map", {}).get("map", []):
        check(entry["value"]["query_node"], permitted_functions, sources)
        name = entry["key"].translate(
            str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
        )
        sources = sources | {name}
    for key, child in node.items():
        if key != "cte_map":
            check(child, permitted_functions, sources)
