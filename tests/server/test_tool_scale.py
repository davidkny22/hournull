# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Measure one call per tool against a synthetic store."""

from dataclasses import replace
from time import perf_counter
from uuid import UUID

import pytest

from hournull.store.contract import ContextRecord
from hournull.store.layout import connect
from hournull.store.writer import EVENT_OPTIONS, seal

from .conftest import sample
from .test_search import RAW, event, start


def populate(store, n):
    base = sample()
    template = replace(event(base, 1, "sample"), observables={"src_ip": ("192.0.2.1", "message")})
    path = store.root / store.stage("logs", [template]).staged[0]
    target = path.with_name("part-" + str(base.hz_event_id) + ".parquet.tmp")
    # Replicate the writer's layout and summary. Only IDs and observable values vary.
    with connect() as db:
        db.execute("SET threads=1")
        db.execute("SET memory_limit='256MB'")
        metadata = db.execute(
            "SELECT value FROM parquet_kv_metadata(?) WHERE key='hz'", [str(path)]
        ).fetchone()[0]
        db.execute(
            f"""COPY (
              SELECT p.* REPLACE (
                (lpad(to_hex(i),32,'0')::UUID) AS hz_event_id,
                CASE WHEN i%1000=0 THEN '192.0.2.1' ELSE '192.0.2.2' END AS src_ip
              ) FROM read_parquet(?,hive_partitioning=false) p CROSS JOIN range(?) t(i)
            ) TO ? ({EVENT_OPTIONS})""",  # noqa: S608
            [str(path), n, str(target), metadata.decode()],
        )
    seal(target)
    store.publish([target.relative_to(store.root).as_posix()])
    store.replace_context("logs", [ContextRecord("service", name="dns")])


@pytest.mark.slow
@pytest.mark.parametrize("n", [2000, 1_000_000])
def test_tool_times(setup, n):
    populate(setup[1], n)
    call, _ = start(setup, RAW)
    wanted = n // 1000
    for tool, params in [
        ("describe_store", {}),
        ("search_events", dict(where=[dict(field="src_ip", op="eq", value="192.0.2.1")], limit=5)),
        ("entity_timeline", dict(kind="ip", value="192.0.2.1", limit=5)),
        ("count_by", dict(field="src_ip")),
        ("top_values", dict(field="src_ip", k=1)),
        ("read_untrusted", dict(event_id=str(UUID(int=0)), field="message")),
        ("lookup_context", dict(kind="service", key="dns")),
    ]:
        before = perf_counter()
        result = call(tool, **params)
        elapsed = perf_counter() - before
        if tool == "describe_store":
            assert {"dataset": "logs"} in result["rows"]
        elif tool in ("search_events", "entity_timeline"):
            assert result["total_matched"] == wanted
            assert len(result["rows"]) == min(5, wanted)
        elif tool == "count_by":
            assert result["rows"] == [
                {"value": "192.0.2.1", "count": wanted},
                {"value": "192.0.2.2", "count": n - wanted},
            ]
        elif tool == "top_values":
            assert result["rows"] == [{"value": "192.0.2.2", "count": n - wanted}]
            assert result["truncated"]
        elif tool == "read_untrusted":
            assert result["value"] == "sample"
        else:
            assert result["rows"][0]["name"] == "dns"
        print(f"{n} events, {tool} {elapsed:.6f}s")
