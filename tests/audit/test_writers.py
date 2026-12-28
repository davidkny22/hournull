# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import multiprocessing as mp
from concurrent.futures import ThreadPoolExecutor
from threading import Event

from hournull.audit import verification, verify
from hournull.cli import main

from .support import records, write


def test_processes(tmp_path):
    processes = [mp.Process(target=write, args=(tmp_path, 500)) for _ in range(4)]
    try:
        for process in processes:
            process.start()
        for process in processes:
            process.join(600)
            assert process.exitcode == 0
    finally:
        for process in processes:
            if process.is_alive():
                process.kill()
                process.join(5)
    events = records(tmp_path)
    assert len({e["metadata"]["uid"] for e in events}) == 2000
    assert verify(tmp_path).count == 2000


def test_snapshot(tmp_path, monkeypatch, capsys):
    write(tmp_path, 2)
    reading = Event()
    appended = Event()
    original = verification._check

    def overlap(*args):
        reading.set()
        assert appended.wait(5)
        return original(*args)

    monkeypatch.setattr(verification, "_check", overlap)

    def writer():
        assert reading.wait(5)
        write(tmp_path, 3)
        appended.set()

    with ThreadPoolExecutor(1) as pool:
        pending = pool.submit(writer)
        assert main(["audit", "verify", "--dir", str(tmp_path)]) == 0
        pending.result(timeout=10)
    assert "Verified events in the chain: 2." in capsys.readouterr().out
    assert verify(tmp_path).count == 5


def test_verify_waits_for_writer(tmp_path):
    from hournull.store.locks import exclusive

    write(tmp_path, 1)
    started = Event()

    def checking():
        started.set()
        return verify(tmp_path)

    with ThreadPoolExecutor(1) as pool:
        with exclusive(tmp_path / "audit.lock", wait=True):
            pending = pool.submit(checking)
            assert started.wait(5)
            try:
                pending.result(timeout=0.2)
            except TimeoutError:
                pass
            else:
                raise AssertionError("Verification did not wait for the audit lock.")
        assert pending.result(timeout=5).count == 1
