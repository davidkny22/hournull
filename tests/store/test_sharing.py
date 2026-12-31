# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that the store keeps working while another process holds one of its files open."""

from concurrent.futures import ThreadPoolExecutor
from multiprocessing import get_context
from pathlib import Path
from threading import Barrier
from time import perf_counter
from uuid import UUID

import pytest

from hournull import shared_files
from hournull.config.schema import Scope
from hournull.store import database, writer
from hournull.store.removal import remove


def test_only_permission_retries(monkeypatch):
    clock = 0.0

    def pause(delay):
        nonlocal clock
        clock += delay

    monkeypatch.setattr(shared_files, "perf_counter", lambda: clock)
    monkeypatch.setattr(shared_files, "sleep", pause)

    def exercise(write):
        attempts = 0
        error = PermissionError("Access denied.")

        def busy():
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise error
            return "available"

        assert shared_files.retry_permission(busy, write=write) == "available"

        def denied():
            nonlocal attempts
            attempts += 1
            # Stop a retry loop even if it never advances the simulated clock.
            if attempts > 100_000:
                pytest.fail("The retry loop did not stop.")
            raise error

        attempts = 0
        start = clock
        with pytest.raises(PermissionError) as caught:
            shared_files.retry_permission(denied, write=write)
        assert caught.value is error and attempts > 1
        elapsed = clock - start
        for error in (FileNotFoundError(), OSError("Full disk.")):
            attempts = 0
            with pytest.raises(type(error)):
                shared_files.retry_permission(denied, write=write)
            assert attempts == 1
        return elapsed

    read_wait, write_wait = exercise(False), exercise(True)
    assert 0 < read_wait < write_wait < float("inf")


def test_retry_generation(tmp_path, monkeypatch):
    path = tmp_path / "_generation"
    writer.bump_generation(tmp_path)
    before = path.read_bytes()
    db = database.Database(tmp_path, None, Scope(), tmp_path / "spill", None)
    replace = Path.replace
    read = Path.read_bytes

    def busy_replace(self, target):
        monkeypatch.setattr(Path, "replace", replace)
        assert target == path and path.read_bytes() == before
        raise PermissionError("The file is open.")

    attempts = 0

    def busy_read(self):
        nonlocal attempts
        attempts += 1
        if attempts > 1:
            return read(self)
        assert self == path
        raise PermissionError("The file is being replaced.")

    monkeypatch.setattr(Path, "replace", busy_replace)
    writer.bump_generation(tmp_path)
    monkeypatch.setattr(Path, "read_bytes", busy_read)
    assert db._generation() == read(path) != before
    assert attempts == 2


def test_slow_replacement(tmp_path, monkeypatch):
    # On a crowded computer, Windows can refuse the file for much longer than the replacement takes.
    writer.bump_generation(tmp_path)
    clock = refused_for = 0.0
    read = Path.read_bytes

    def pause(delay):
        nonlocal clock
        clock += delay

    def refused(self):
        if clock < refused_for:
            raise PermissionError("The file is being replaced.")
        return read(self)

    monkeypatch.setattr(shared_files, "perf_counter", lambda: clock)
    monkeypatch.setattr(shared_files, "sleep", pause)
    monkeypatch.setattr(Path, "read_bytes", refused)
    db = database.Database(tmp_path, None, Scope(), tmp_path / "spill", None)

    def call(seconds):
        """Return how long a call waits for a file that is refused for these seconds."""
        nonlocal clock, refused_for
        clock, refused_for = 0.0, seconds
        try:
            with db.call():
                pass
        except PermissionError:
            assert clock < seconds
        return clock

    # A server that starts says soon that it cannot read the store.
    assert call(2) < 1
    # Other scopes can keep that server running, so this one has to wait from now on.
    assert 9 <= call(9) < 10
    assert call(60) == 10
    assert call(0) == 0


@pytest.mark.parametrize("name", ["part", "context", "merged"])
def test_retry_removal(tmp_path, name, monkeypatch):
    path = tmp_path / f"{name}-example.parquet"
    path.touch()
    writer.seal(path)
    unlink = Path.unlink

    def busy(self, **kwargs):
        monkeypatch.setattr(Path, "unlink", unlink)
        assert self == path
        raise PermissionError("A reader is active.")

    monkeypatch.setattr(Path, "unlink", busy)
    assert remove(tmp_path, path)
    assert not path.exists()


# Allow for process startup and scheduling delays. Limit an individual stall,
# not the time to complete all the replacements.
_STALL = 60


def _publish(root, ready, count, progress):
    if not ready.wait(_STALL):
        raise TimeoutError("The reader did not start.")
    for i in range(count):
        writer.bump_generation(root)
        progress.value = i + 1


# Replacing the file many times makes a read during replacement more likely.
@pytest.mark.parametrize("count", [100, pytest.param(1000, marks=pytest.mark.slow)])
def test_generation_processes(tmp_path, count):
    context = get_context("spawn")
    ready = context.Event()
    writer.bump_generation(tmp_path)
    db = database.Database(tmp_path, None, Scope(), tmp_path / "spill", None)
    first = db._generation()
    both = Barrier(2, timeout=_STALL, action=ready.set)
    progress = context.Value("i", 0)
    process = context.Process(target=_publish, args=(tmp_path, ready, count, progress))

    def read():
        seen = set()
        reads = 0
        completed = 0
        deadline = perf_counter() + _STALL
        while process.is_alive():
            value = db._generation()
            assert value is not None
            seen.add(UUID(value.decode("ascii")))
            reads += 1
            if reads == 1:
                both.wait()
            if progress.value != completed:
                completed = progress.value
                deadline = perf_counter() + _STALL
            assert perf_counter() < deadline, f"Writer stalled after {completed} replacements."
        return reads, seen

    process.start()
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            other = pool.submit(read)
            reads, seen = read()
            more, observed = other.result(timeout=_STALL)
        process.join(timeout=5)
        assert process.exitcode == 0 and progress.value == count
        assert len(seen | observed) > 1 and db._generation() != first
        print(f"Completed {count} replacements and {reads + more} reads.")
    finally:
        if process.is_alive():
            process.kill()
            process.join(timeout=5)
