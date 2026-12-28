# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

from dataclasses import replace
from datetime import timedelta
from time import perf_counter
from uuid import UUID

import pytest

from hournull.store import DuckDBBackend
from hournull.store.contract import TypedQuery

from .test_store import ALL, NOW, event


@pytest.mark.slow
def test_description(tmp_path):
    backend = DuckDBBackend(tmp_path)
    batch_size = 50_000
    target = 1_000_000
    template = event()
    for start in range(0, target, batch_size):
        batch = [
            replace(
                template,
                hz_event_id=UUID(int=template.hz_event_id.int + i),
                time=NOW.replace(hour=0) + timedelta(days=i % 2, microseconds=i),
            )
            for i in range(start, start + batch_size)
        ]
        begin = perf_counter()
        receipt = backend.stage("logs", batch)
        staged = perf_counter() - begin
        if start == 0:
            size = sum((tmp_path / name).stat().st_size for name in receipt.staged)
            assert receipt.bytes_written == size
            assert len(receipt.staged) == 2
        begin = perf_counter()
        backend.publish(receipt.staged)
        published = perf_counter() - begin
        if start == 0:
            final = sum(p.stat().st_size for p in tmp_path.rglob("*.parquet"))
            assert final == size
            print(f"stage {batch_size}: {staged:.6f}s, {size} bytes")
            generation = (tmp_path / "_generation").stat().st_size
            print(
                f"publish {batch_size}: {published:.6f}s, {final} bytes, "
                f"generation {generation} bytes"
            )
    reader = backend.open_readonly()
    begin = perf_counter()
    result = reader.run(TypedQuery("describe_store"), ALL)
    elapsed = perf_counter() - begin
    print(f"describe_store {target}: {elapsed:.6f}s")
    assert {"class": "dns_activity", "field": "host", "flagged": True} in result.rows
    page = reader.run(TypedQuery("search_events", limit=20), ALL)
    assert page.total_matched == target and len(page.rows) == 20
