# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Preserve values and types for DuckDB's scalar type spellings."""

import json
from pathlib import Path

import pytest

from hournull.server import open_server
from hournull.server.sql_checker import check_sql
from hournull.server.validation import ParameterError


def test_scalar_type_spellings(setup):
    samples = json.loads(Path(__file__).with_name("type_samples.json").read_text())
    cfg, reader = open_server(setup[0])
    with reader._instance(cfg.scopes["reader"]) as (db, _):
        names = db.execute(
            "SELECT DISTINCT logical_type,type_name FROM duckdb_types() WHERE internal"
        ).fetchall()
        names += [
            ("VARCHAR", "CHARACTER"),
            ("VARCHAR", "CHARACTER VARYING"),
            ("VARCHAR", "VARCHAR(12)"),
            ("VARCHAR", "CHAR(1)"),
            ("DECIMAL", "DECIMAL(10,2)"),
            ("DECIMAL", "NUMERIC(10,2)"),
            ("DOUBLE", "DOUBLE PRECISION"),
            ("TIME", "TIME WITHOUT TIME ZONE"),
            ("TIMESTAMP", "TIMESTAMP WITHOUT TIME ZONE"),
        ]
        for family, name in names:
            if family not in samples:
                continue
            query = "SELECT '" + samples[family].replace("'", "''") + "'::" + name + " AS value"
            original = db.execute(query)
            expected_type = str(original.description[0][1])
            expected = original.fetchall()
            result = db.execute(check_sql(query, 1))
            assert str(result.description[0][1]) == expected_type, name
            assert result.fetchall() == expected, name


@pytest.mark.parametrize("replacement", ["DOUBLE", "DECIMAL(12,4)", "BIGINT"])
def test_different_types_stay_different(monkeypatch, replacement):
    from sqlglot import exp

    monkeypatch.setattr(
        exp.Select, "sql", lambda *_args, **_kwargs: f"SELECT CAST(1 AS {replacement})"
    )
    with pytest.raises(ParameterError, match="changed"):
        check_sql("SELECT CAST(1 AS DECIMAL(10,2))", 1)
