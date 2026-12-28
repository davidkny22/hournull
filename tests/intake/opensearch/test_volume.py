# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Measure a minute of fixed-size alerts and the high-water mark during staging."""

import json
from time import perf_counter

import duckdb
import pytest

from hournull.store import DuckDBBackend
from tests.intake.test_volume import peak_bytes

from .test_import import run


@pytest.mark.slow
def test_minute(cluster, monkeypatch):
    c = cluster
    source = {
        "timestamp": c.start.isoformat(),
        "rule": {"id": "123", "description": "Alert"},
        "agent": {"id": "1", "name": "host"},
        "full_log": "",
        "@timestamp": c.ms,
    }
    source["full_log"] = "x" * (2048 - len(json.dumps(source)))
    count = 50000
    c.docs = [(c.ms, "logs-a", str(i), source) for i in range(count)]
    peaks = []
    sizes = []
    widths = []
    stage = DuckDBBackend.stage

    def sample(self, dataset, events):
        sizes.append(len(events))
        widths.append((sum(len(e.encoded) for e in events), len(events[-1].encoded)))
        result = stage(self, dataset, events)
        peaks.append(peak_bytes())
        return result

    monkeypatch.setattr(DuckDBBackend, "stage", sample)
    start = perf_counter()
    assert run(c) == 0
    elapsed = perf_counter() - start
    print("Peak bytes", peak_bytes(), "Records per second", count / elapsed, "Stage peaks", peaks)
    print("Staged events", sizes)
    assert sum(sizes) == count and max(sizes) <= 50000
    limit = 32 * 1024 * 1024
    assert all(total - last < limit <= total for total, last in widths[:-1])
    assert widths[-1][0] - widths[-1][1] < limit
    assert len(sizes) > 1
    assert peaks[-1] < 2 * peaks[1]
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").count(
        "*"
    ).fetchall() == [(count,)]
