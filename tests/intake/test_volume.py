# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Measure the whole command and peak resident memory after each stage."""

import json
import sys
from pathlib import Path
from time import perf_counter

import duckdb
import pytest

from hournull.cli import main
from hournull.store import DuckDBBackend


@pytest.mark.slow
def test_whole_files(logs, capsys):
    count = 100_000
    files = 24
    size, extra = divmod(count, files)
    for index in range(files):
        line = json.dumps({"at": "2020-01-01T00:00:00Z", "msg": str(index)}) + "\n"
        (logs / str(index)).write_bytes(line.encode() * (size + (index < extra)))
    assert main(["ingest", "--dataset", "web", "logs"]) == 0
    output = capsys.readouterr().out
    assert output.count("Records read") == files * 2
    journal = Path("hournull-data/_ingested.jsonl").read_bytes().splitlines()
    assert len(journal) == 2
    assert sum(len(json.loads(line)["files"]) for line in journal) == files
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").count(
        "*"
    ).fetchall() == [(count,)]


def peak_bytes():
    """Return the peak resident memory of this process."""
    if sys.platform != "win32":
        import resource

        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
            1 if sys.platform == "darwin" else 1024
        )
    import ctypes

    # PROCESS_MEMORY_COUNTERS starts with two DWORDs followed by eight SIZE_Ts.
    class Counters(ctypes.Structure):
        _fields_ = [
            ("size", ctypes.c_uint32),
            ("faults", ctypes.c_uint32),
            ("values", ctypes.c_size_t * 8),
        ]

    counters = Counters()
    handle = ctypes.windll.kernel32.GetCurrentProcess()
    if not ctypes.windll.psapi.GetProcessMemoryInfo(
        ctypes.c_void_p(handle), ctypes.byref(counters), ctypes.sizeof(counters)
    ):
        raise ctypes.WinError()
    return counters.values[0]


@pytest.mark.slow
def test_volume(logs: Path, monkeypatch):
    from hournull.intake import importing
    from hournull.intake.batch import Importer

    times = {"identify": 0.0, "read": 0.0, "stage": 0.0, "commit": 0.0}

    def timed(func, name):
        def run(*args, **kwargs):
            before = perf_counter()
            try:
                return func(*args, **kwargs)
            finally:
                times[name] += perf_counter() - before

        return run

    monkeypatch.setattr(importing, "capture", timed(importing.capture, "identify"))
    monkeypatch.setattr(importing, "commit", timed(importing.commit, "commit"))
    monkeypatch.setattr(Importer, "read", timed(Importer.read, "read"))
    peaks = []
    original = timed(DuckDBBackend.stage, "stage")

    def measure(self, dataset, events):
        assert len(events) <= 50_000
        result = original(self, dataset, events)
        peaks.append(peak_bytes())
        print(len(peaks), peaks[-1], flush=True)
        return result

    monkeypatch.setattr(DuckDBBackend, "stage", measure)
    line = b'{"at":"2020-01-01T00:00:00Z"}\n'
    count = 1_000_000
    with (logs / "events").open("wb") as stream:
        stream.writelines(line for _ in range(count))
    start = perf_counter()
    assert main(["ingest", "--dataset", "web", "logs"]) == 0
    elapsed = perf_counter() - start
    print("Elapsed seconds", elapsed, "Seconds including nested staging", times)
    assert (
        duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet")
        .count("*")
        .fetchall()[0][0]
        == count
    )
    print("Records per second", count / elapsed, "Peak bytes", peaks)
    assert len(peaks) == count // 50_000
    # After allocator warmup, another full copy of the working set must not accumulate.
    assert peaks[-1] < 2 * peaks[1]
