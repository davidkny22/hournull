# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find the text fields of an event and the fields that reference queries read."""

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from sqlglot import exp, parse_one
from sqlglot.errors import SqlglotError

from hournull.bench.questions import Question
from hournull.store.forms import OBSERVABLES

type Path = tuple[str, ...]


def _literal(node: exp.Expression | None) -> Path:
    """Return the plain keys at the start of a JSON path."""
    if isinstance(node, exp.Literal) and node.is_string and node.name.startswith("/"):
        return tuple(k.replace("~1", "/").replace("~0", "~") for k in node.name[1:].split("/"))
    if not isinstance(node, exp.JSONPath):
        return ()
    parts = []
    for item in node.expressions:
        if isinstance(item, exp.JSONPathRoot):
            continue
        if not isinstance(item, (exp.JSONPathKey, exp.JSONPathSubscript)) or not isinstance(
            item.this, (str, int)
        ):
            break
        if isinstance(item, exp.JSONPathSubscript) and str(item.this).startswith("-"):
            break
        parts.append(str(item.this))
    return tuple(parts)


def _paths(column: exp.Column, path: Path) -> Iterator[Path]:
    """Yield the path of each field that the expression around `column` reads."""
    node: exp.Expression = column
    while (parent := node.parent) is not None:
        if isinstance(parent, (exp.JSONExtract, exp.JSONExtractScalar)) and parent.this is node:
            if isinstance(parent.expression, exp.Array):
                for item in parent.expression.expressions:
                    if not isinstance(item, exp.Literal):
                        yield path
                        return
                    extract = parse_one(
                        f"JSON_EXTRACT(event, {item.sql(dialect='duckdb')})", dialect="duckdb"
                    )
                    yield path + _literal(extract.expression)
                return
            suffix = _literal(parent.expression)
        elif (
            isinstance(parent, exp.Dot)
            and parent.this is node
            and isinstance(parent.expression, exp.Identifier)
        ):
            suffix = (parent.expression.name,)
        elif isinstance(parent, exp.Bracket) and parent.this is node:
            suffix = tuple(k.name for k in parent.expressions if isinstance(k, exp.Literal))
        elif (
            isinstance(parent, exp.Anonymous)
            and parent.name.lower()
            in {
                "json_value",
                "json_extract_path",
                "json_extract_path_text",
                "json_exists",
                "json_type",
                "json_array_length",
                "json_keys",
            }
            and len(parent.expressions) == 2
            and parent.expressions[0] is node
            and isinstance(parent.expressions[1], exp.Literal)
        ):
            extract = parse_one(
                f"JSON_EXTRACT(event, {parent.expressions[1].sql(dialect='duckdb')})",
                dialect="duckdb",
            )
            suffix = _literal(extract.expression)
        elif isinstance(parent, exp.Paren):
            node = parent
            continue
        else:
            break
        if not suffix:
            break
        path += suffix
        node = parent
    yield path


@dataclass
class References:
    """The event columns and fields that reference queries read."""

    columns: set[str] = field(default_factory=set)
    paths: set[Path] = field(default_factory=set)

    def protects(self, path: Path, observed: dict[str, str]) -> bool:
        """Return whether a query reads this field, a field above it or a field inside it.

        `observed` maps each column to the field that fills it.
        """
        return any(path[: len(p)] == p or p[: len(path)] == path for p in self.paths) or any(
            column in self.columns and source == ".".join(path)
            for column, source in observed.items()
        )


def references(questions: tuple[Question, ...]) -> References:
    """Collect the columns and fields that the reference queries read.

    A query that reads the whole event protects every field. Raise ValueError when a query cannot
    be parsed.
    """
    reads = References()
    for q in questions:
        if not q.reference_query:
            continue
        try:
            tree = parse_one(q.reference_query, dialect="duckdb")
            aliases = {table.alias_or_name.casefold() for table in tree.find_all(exp.Table)}
            if tree.find(exp.Columns) or any(
                j.method == "NATURAL" for j in tree.find_all(exp.Join)
            ):
                reads.paths.add(())
                reads.columns.update(OBSERVABLES)
                continue
            for join in tree.find_all(exp.Join):
                for key in join.args.get("using") or []:
                    reads.columns.add(key.name.casefold())
                    if key.name.casefold() == "event":
                        reads.paths.add(())
            for column in tree.find_all(exp.Column):
                if isinstance(column.parent, exp.Star) and column.arg_key == "except_":
                    continue
                reads.columns.add(column.name.casefold())
                names = [part.name for part in column.parts]
                for index, name in enumerate(names):
                    if name.casefold() != "event":
                        continue
                    if index == 0 and len(names) > 1 and "event" in aliases:
                        continue
                    reads.paths.update(_paths(column, tuple(names[index + 1 :])))
                    break
                if column.name.casefold() in aliases and not column.table:
                    reads.paths.add(())
            for star in tree.find_all(exp.Star):
                if isinstance(star.parent, exp.Count):
                    continue
                excluded = {k.name.casefold() for k in star.args.get("except_") or []}
                reads.columns.update(set(OBSERVABLES) - excluded)
                if "event" not in excluded:
                    reads.paths.add(())
        except SqlglotError as exc:
            raise ValueError(
                f"{q.id} has a reference_query that hournull cannot parse. "
                "Write it with simpler DuckDB syntax."
            ) from exc
    return reads


def _texts(value: Any, path: Path) -> Iterator[Path]:
    """Yield the path of each string inside a value."""
    if isinstance(value, str):
        yield path
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from _texts(child, (*path, str(i)))
    elif isinstance(value, dict):
        for key, child in value.items():
            if len(path) == 2 and path[0] == "unmapped" and key == "name":
                continue
            yield from _texts(child, (*path, key))


def child(value: Any, key: str) -> Any:
    """Return the element or field at `key`, or None when there is none."""
    if isinstance(value, list) and key.isdecimal() and int(key) < len(value):
        return value[int(key)]
    return value.get(key) if isinstance(value, dict) else None


def fields(event: dict[str, Any], flags: list[str]) -> Iterator[Path]:
    """Yield the path of each text value under the flagged fields.

    Metadata and the names of unmapped fields are left out.
    """
    for flag in flags:
        path = tuple(flag.split("."))
        if path[0] == "metadata":
            continue
        value: Any = event
        for key in path:
            value = child(value, key)
        for leaf in _texts(value, path):
            if not (len(leaf) == 3 and leaf[0] == "unmapped" and leaf[-1] == "name"):
                yield leaf
