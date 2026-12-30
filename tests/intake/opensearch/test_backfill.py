# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Resume a sparse year from the last durable minute after a process dies."""

import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from hournull.intake import batch

from .test_import import LOG, doc, messages, run

CHILD = """
import os,sys
from datetime import datetime
sys.path.insert(0,sys.argv[1])
from test_volume import peak_bytes
from hournull.cli import main
from hournull.intake import watch,journal
watch.now=lambda:datetime.fromisoformat(sys.argv[2])
finish=journal.finish
def stop(root,backend,record):
    finish(root,backend,record)
    if any(end>=int(sys.argv[4]) for start,end in record.get("completed",[])):
        print(peak_bytes(),flush=True)
        os._exit(17)
if sys.argv[4]:
    journal.finish=stop
status=main(["ingest","--source","siem","--since",sys.argv[3]])
print(peak_bytes(),flush=True)
sys.exit(status)
"""


@pytest.mark.slow
def test_year(cluster):
    c = cluster
    days = 365
    c.start = c.now - timedelta(days=days)
    c.ms = int(c.start.timestamp()) * 1000
    length = days * 24 * 60
    c.docs = [
        doc(c, "first"),
        doc(c, "middle", length // 2 * 60000),
        doc(c, "last", (length - 1) * 60000),
    ]
    midpoint = c.ms + length // 2 * 60000
    request_counts = []
    peaks = []
    for stop in (True, False):
        c.calls.clear()
        result = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-c",
                CHILD,
                str(Path(__file__).resolve().parents[1]),
                c.now.isoformat(),
                c.start.isoformat(),
                str(midpoint) if stop else "",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        assert result.returncode == (17 if stop else 0), result.stderr
        peaks.append(int(result.stdout.splitlines()[-1]))
        request_counts.append(len(c.calls))
        if stop:
            assert LOG.exists()
            assert sum(size for _, size in c.batches) < length
    cursor = c.ms
    for first, size in c.batches:
        assert first == cursor
        assert 0 < size <= 65534
        cursor += size * 60000
    assert cursor == c.ms + length * 60000
    assert messages() == ["first", "last", "middle"]
    print("Minutes", length, "Requests", request_counts, "Peak bytes", peaks, flush=True)


@pytest.mark.parametrize("limit", ["LIMIT", "BYTE_LIMIT"])
def test_commit_at_minute_end(cluster, monkeypatch, limit):
    c = cluster
    c.docs = [doc(c, "a"), doc(c, "b"), doc(c, "c"), doc(c, "d", 60000)]
    monkeypatch.setattr(batch, limit, 2)
    assert run(c) == 0
    records = [json.loads(line) for line in LOG.read_bytes().splitlines()]
    assert [r["slices"] for r in records] == [[c.ms], [c.ms + 60000]]
    assert [list(r["counts"].values()) for r in records] == [[3], [1]]
    assert messages() == ["a", "b", "c", "d"]


def test_pages_share_a_part(cluster):
    c = cluster
    c.docs = [doc(c, str(i)) for i in range(2050)]
    assert run(c) == 0
    records = [json.loads(line) for line in LOG.read_bytes().splitlines()]
    assert sum(len(r["staged"]) for r in records) == 1
    assert messages() == sorted(str(i) for i in range(2050))


def test_resume_without_since(cluster, monkeypatch):
    from hournull.cli import main
    from hournull.intake.opensearch import poll

    from .test_import import CMD

    c = cluster
    c.now += timedelta(days=2)
    c.docs = [doc(c, "first"), doc(c, "gap", 60000), doc(c, "recent", 2 * 86400000)]
    answer = c.answer

    def interrupt(method, path, body):
        if c.batches and "aggs" in body:
            return {"status": 503}
        return answer(method, path, body)

    with monkeypatch.context() as patch:
        patch.setattr(poll, "COUNT_MINUTES", 1)
        patch.setattr(c, "answer", interrupt)
        assert run(c) == 1
    assert messages() == ["first"]
    assert main(CMD) == 0
    assert messages() == ["first", "gap", "recent"]


def test_gap_before_an_earlier_import(cluster, monkeypatch):
    from hournull.cli import main
    from hournull.intake.opensearch import poll

    from .test_import import CMD

    c = cluster
    c.now += timedelta(days=4)
    day = 24 * 60 * 60 * 1000
    c.docs = [doc(c, "first"), doc(c, "gap", day), doc(c, "recent", 4 * day - 60000)]
    assert main(CMD) == 0
    assert messages() == ["recent"]
    c.now += timedelta(days=1)
    assert main(CMD) == 0  # The day of the first import is finished now.
    answer = c.answer

    def interrupt(method, path, body):
        if len(c.batches) > before and "aggs" in body:
            return {"status": 503}
        return answer(method, path, body)

    before = len(c.batches)
    with monkeypatch.context() as patch:
        patch.setattr(poll, "COUNT_MINUTES", 1)
        patch.setattr(c, "answer", interrupt)
        assert run(c) == 1
    assert messages() == ["first", "recent"]
    assert main(CMD) == 0
    assert messages() == ["first", "gap", "recent"]
    before = len(c.batches)
    assert main(CMD) == 0
    assert messages() == ["first", "gap", "recent"]
    # Only the open minutes of the last day are asked for again.
    assert sum(size for _, size in c.batches[before:]) <= 24 * 60 + 1
