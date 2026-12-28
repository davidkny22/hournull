# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

from time import perf_counter

import pytest

from hournull.ocsf import get_class
from hournull.store import DuckDBBackend
from hournull.store.layout import EVENT, connect


def _write_events(root, count):
    folder = root / "dataset=logs/class=dns_activity/date=2000-01-01"
    folder.mkdir(parents=True)
    path = folder / "part-sample.parquet"
    # Keep each JSON document at 1,500 ASCII bytes including its unique row number.
    uid = get_class("dns_activity").uid
    extra = ", ".join(
        f'NULL::{kind} AS "{name}"'
        for name, kind in EVENT.items()
        if name not in {"class_uid", "observed", "event"}
    )
    with connect() as db:
        db.execute("SET threads=1")
        db.execute("SET memory_limit='256MB'")
        db.execute(
            f"""
            COPY (
              SELECT {extra}, ? AS class_uid, map() AS observed,
                ('{{"id":"' || lpad(i::varchar, 10, '0') || '","message":"'
                 || if(i = ? - 1, 'solitary', 'ordinary') || repeat('x', ?) || '"}}')::JSON AS event
              FROM range(?) t(i)
            ) TO ? (FORMAT PARQUET, ROW_GROUP_SIZE 8192, KV_METADATA {{hz: '{{}}'}})
            """,  # noqa: S608
            [uid, count, 1500 - len('{"id":"0000000000","message":"ordinary"}'), count, str(path)],
        )


def _peak_bytes():
    """Return the most memory this process has used, in bytes."""
    import sys

    if sys.platform == "win32":
        import ctypes

        # PROCESS_MEMORY_COUNTERS starts with two DWORDs then PeakWorkingSetSize.
        counters = (ctypes.c_size_t * 10)()
        size = ctypes.sizeof(counters)
        handle = ctypes.c_void_p(ctypes.windll.kernel32.GetCurrentProcess())
        if not ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), size):
            raise ctypes.WinError()
        return counters[8 // ctypes.sizeof(ctypes.c_size_t)]
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
        1 if sys.platform == "darwin" else 1024
    )


@pytest.mark.slow
def test_evidence_scale(tmp_path):
    for count in (10, 1_000_000):
        root = tmp_path / str(count)
        _write_events(root, count)
        reader = DuckDBBackend(root).open_readonly()
        for value, expected in (("nonexistent", False), ("solitary", True)):
            start = perf_counter()
            found = reader.value_exists(value, "value_set", ["logs"])
            elapsed = perf_counter() - start
            peak = _peak_bytes()
            print(f"{count} {value} {elapsed:.6f}s peak {peak} bytes")
            assert found is expected
