# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

# ruff: noqa: S608
"""Check that admitted mixtures of queries return the same rows before and after formatting."""

import os
import random
from itertools import chain
from pathlib import Path

import duckdb
import pytest

from hournull.server import open_server
from hournull.server.sql_checker import check_sql
from hournull.server.validation import ParameterError

from .sql_oracle import allowed_functions, check, parsed
from .test_sql import corpus

SEED = 1470865507


def queries(count):
    rng = random.Random(SEED)  # noqa: S311
    ordinary = corpus("ordinary")
    refused = corpus("refused")
    sources = ["events", "context", "hidden", "read_csv('probe.csv')", "'probe.csv'"]
    for _ in range(count):
        good = rng.choice(ordinary)
        bad = rng.choice(refused)
        name = rng.choice(["x", "EVENTS", "context", '"probe.csv"', "hidden"])
        sub = rng.choice([good, bad])
        source = rng.choice(sources)
        number = rng.randrange(count)
        yield rng.choice(
            [
                f"WITH {name} AS ({sub}) SELECT {number} FROM {name}",
                f"SELECT {number} FROM {source} WHERE EXISTS ({sub})",
                f"SELECT {number} FROM ({good}) a WHERE EXISTS ({bad})",
                f"SELECT {number} FROM ({sub}) a ORDER BY 1",
                f"{good} /* {number} */; {bad}",
                f"SELECT {number} FROM ({good}) a UNION ALL SELECT {number} FROM {source}",
                f"SELECT {number} FROM ({good}) a WHERE false AND EXISTS ({sub})",
                f"SELECT {number} FROM ({bad}) b JOIN ({good}) a ON true",
            ]
        )


@pytest.mark.slow
def test_mixed_queries(setup, monkeypatch):
    config, _ = setup
    monkeypatch.chdir(config.parent)
    probe = Path("probe.csv")
    probe.write_text("marker\noutside\n")
    from dataclasses import replace

    from .conftest import sample

    _, store = setup
    base = sample()
    rows = [
        replace(base, event={**base.event, **event}, observables={"host": (host, "message")})
        for event, host in [
            ({"a": 1, "a!": 2, "b": {"a": "x", "c": 3}, "n": 5}, "h1"),
            ({"a": "x", "b": {"a": "y"}, "n": None}, "h2"),
            ({}, "h3"),
        ]
    ]
    store.publish(store.stage("logs", rows).staged)
    cfg, reader = open_server(config)
    scope = cfg.scopes["reader"]
    admitted = 0
    with reader._instance(scope) as (db, _):
        assert db.execute("SELECT count(*) FROM events").fetchone() == (len(rows),)
        permitted = allowed_functions(db)

    def outcome(sql):
        try:
            with reader._instance(scope) as (db, _):
                tree = parsed(db, sql)
                assert tree["type"] in {"SELECT_NODE", "SET_OPERATION_NODE"}
                check(tree, permitted)
                statements = db.extract_statements(sql)
                assert len(statements) == 1 and statements[0].type == duckdb.StatementType.SELECT
                return sorted(map(repr, db.execute(sql).fetchall()))
        except duckdb.Error as exc:
            return type(exc).__name__

    count = int(os.environ.get("HOURNULL_SQL_MIX_COUNT", "48000"))
    assert count > 0 and count % 2 == 0
    for query in chain(queries(count // 2), expressions(count // 2)):
        try:
            checked = check_sql(query, scope.max_rows)
        except ParameterError:
            continue
        admitted += 1
        original = outcome(query)
        generated = outcome(checked)
        assert generated == original, (query, checked, original, generated)
    assert probe.read_text() == "marker\noutside\n"
    assert not Path("probe.db").exists()
    assert 0 < admitted < count
    print(f"Seed {SEED}, admitted {admitted} of {count}.")


def expressions(count):
    rng = random.Random(SEED)  # noqa: S311
    paths = ["'$.a'", "'$.b'", "'$.b.a'", "'a'", "'$.n'"]

    def expression(depth=0):
        chance = rng.random()

        def arrow():
            return "event" + "".join(
                rng.choice(["->", "->>"]) + rng.choice(paths) for _ in range(rng.randint(1, 2))
            )

        if depth > 2 or chance < 0.45:
            return (
                arrow()
                if rng.random() < 0.8
                else rng.choice(["host", "activity_id", "'x'", "5", "(" + arrow() + ")"])
            )
        if chance < 0.75:
            return (
                expression(depth + 1)
                + rng.choice([" = ", " <> ", " || ", " LIKE ", " AND ", " OR ", " + ", " < "])
                + expression(depth + 1)
            )
        return rng.choice(
            [
                "{} IS NOT NULL",
                "{} IN ('x','1')",
                "NOT {}",
                "lower({})",
                "({})",
                "{} BETWEEN '0' AND '9'",
                "CASE WHEN {} THEN 1 ELSE 2 END",
                "{}::VARCHAR",
            ]
        ).format(expression(depth + 1))

    for _ in range(count):
        yield rng.choice(["SELECT {} AS r FROM events", "SELECT host FROM events WHERE {}"]).format(
            expression()
        )


def test_policy_oracle(setup):
    cfg, reader = open_server(setup[0])
    with reader._instance(cfg.scopes["reader"]) as (db, _):
        permitted = allowed_functions(db)
        check(parsed(db, "SELECT count(*) FROM events"), permitted)
        for query in (
            "SELECT * FROM read_csv('outside.csv')",
            "SELECT version()",
            "SELECT * FROM hidden",
            "SELECT * FROM main.events",
            'WITH "outside.csv" AS (SELECT * FROM "outside.csv") SELECT 1',
        ):
            with pytest.raises(AssertionError):
                check(parsed(db, query), permitted)
