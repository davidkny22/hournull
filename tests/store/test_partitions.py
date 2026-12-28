# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from dataclasses import replace
from datetime import timedelta
from uuid import uuid4

import duckdb
import pytest

from hournull.config.schema import Scope
from hournull.store import DuckDBBackend
from hournull.store.contract import Filter, TypedQuery, ValidatedSQL

from .test_store import ALL, NOW, SEARCH, event, put


def test_merged(tmp_path):
    backend = DuckDBBackend(tmp_path)
    first = put(backend, event())
    second = put(backend, event(1))
    merged = first.with_name(f"merged-{uuid4()}.parquet")
    with duckdb.connect() as db:
        db.execute("SET TimeZone='UTC'")
        metadata = json.loads(
            db.execute(
                "SELECT value FROM parquet_kv_metadata(?) WHERE key='hz'", [str(first)]
            ).fetchone()[0]
        )
        metadata["replaces"] = [first.name, second.name]
        db.execute(
            """COPY (SELECT * FROM read_parquet(?,hive_partitioning=false))
                      TO ? (FORMAT PARQUET, KV_METADATA {hz: ?})""",
            [[str(first), str(second)], str(merged), json.dumps(metadata)],
        )
    reader = backend.open_readonly()
    assert reader.run(SEARCH, ALL).total_matched == 2
    assert reader.schema(ALL).classes == ("dns_activity",)


def test_scope_and_validation(tmp_path):
    backend = DuckDBBackend(tmp_path)
    item = event()
    put(backend, item)
    reader = backend.open_readonly()
    assert not reader.run(SEARCH, Scope(("logs",), ())).rows
    for q in (
        replace(SEARCH, classes=("other",)),
        replace(SEARCH, datasets=("other",)),
        replace(SEARCH, fields=("unknown",)),
        replace(SEARCH, where=(Filter("fake", "exists"),)),
    ):
        with pytest.raises(ValueError):
            reader.run(q, ALL)
    with pytest.raises(ValueError):
        reader.run_sql(ValidatedSQL("CREATE TABLE t(i INT)"), replace(ALL, sql=True))
    assert not reader.run(replace(SEARCH, time_from=NOW + timedelta(microseconds=1)), ALL).rows
    with pytest.raises(ValueError):
        backend.stage("../escape", [item])


def test_ip_and_literal(tmp_path):
    backend = DuckDBBackend(tmp_path)
    for i, column in enumerate(("src_ip", "dst_ip")):
        item = event(i)
        address = "::ffff:192.0.2.1"
        item.event["src_endpoint"] = {"ip": address}
        put(
            backend,
            replace(
                item,
                observables={
                    column: (address, "src_endpoint.ip"),
                    "process": ("A_b%", "process.name"),
                },
            ),
        )
    reader = backend.open_readonly()
    assert (
        reader.run(TypedQuery("entity_timeline", kind="ip", value="192.0.2.1"), ALL).total_matched
        == 2
    )
    assert (
        reader.run(replace(SEARCH, where=(Filter("src_ip", "prefix", "192."),)), ALL).total_matched
        == 1
    )
    assert not reader.run(replace(SEARCH, where=(Filter("process", "contains", "a_"),)), ALL).rows
    assert (
        reader.run(
            replace(SEARCH, where=(Filter("process", "contains", "_b%"),)), ALL
        ).total_matched
        == 2
    )


def test_failed_stage(tmp_path):
    backend = DuckDBBackend(tmp_path)
    bad = event(1, instant=NOW + timedelta(days=1))
    bad.event["unmapped"] = object()
    with pytest.raises(TypeError):
        backend.stage("logs", [event(), bad])
    assert not list(tmp_path.rglob("*.tmp"))
    assert not backend.open_readonly().run(SEARCH, ALL).rows


@pytest.mark.parametrize("cores", [2, 16])
def test_scope_threads(tmp_path, monkeypatch, cores):
    import os

    monkeypatch.setattr(os, "cpu_count", lambda: cores)
    reader = DuckDBBackend(tmp_path).open_readonly()
    result = reader.run_sql(
        ValidatedSQL("SELECT current_setting('threads') AS n"), replace(ALL, sql=True)
    )
    assert result.rows == [{"n": min(cores, 8)}]


def test_retiring_context(tmp_path, monkeypatch):
    from pathlib import Path

    from hournull.store.contract import ContextRecord

    backend = DuckDBBackend(tmp_path)
    backend.replace_context("logs", [ContextRecord("asset", host="web", owner="first")])
    old = next(tmp_path.rglob("context-*.parquet"))
    backend.replace_context("logs", [ContextRecord("asset", host="web", owner="second")])
    resolve = Path.resolve

    def during_cleanup(path, **kwargs):
        if path == old:
            raise FileNotFoundError(path)
        return resolve(path, **kwargs)

    monkeypatch.setattr(Path, "resolve", during_cleanup)
    query = TypedQuery("lookup_context", kind="asset", key="web")
    assert [r["owner"] for r in backend.open_readonly().run(query, ALL).rows] == ["second"]
