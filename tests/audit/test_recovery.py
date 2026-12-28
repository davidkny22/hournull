# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import errno
import json
import multiprocessing as mp
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from hournull import durability
from hournull.audit import journal, verify

from .support import records, send, write


def crash(root, stage):
    if stage == "install":
        with patch.object(Path, "replace", lambda *_: os._exit(17)):
            send(root)
    if stage in ("installed", "linked"):
        with patch.object(journal, "attest", lambda *_: os._exit(17)):
            send(root)
    original = journal._write

    def interrupt(stream, data):
        if stage == "half":
            stream.write(data[: len(data) // 2])
        if stage == "newline":
            stream.write(data)
        if stage == "synced":
            original(stream, data)
        os._exit(17)

    with patch.object(journal, "_write", interrupt):
        send(root)


def run_crash(root, stage):
    process = mp.Process(target=crash, args=(root, stage))
    process.start()
    try:
        process.join(15)
        assert process.exitcode == 17
    finally:
        if process.is_alive():
            process.kill()
            process.join(5)


@pytest.mark.parametrize("stage", ["install", "installed"])
def test_first_install(tmp_path, stage):
    run_crash(tmp_path, stage)
    assert (tmp_path / "chain_uid").exists() == (stage == "installed")
    write(tmp_path, 1)
    assert verify(tmp_path).count == 1
    assert not (tmp_path / "chain_uid.tmp").exists()


@pytest.mark.parametrize("stage", ["linked", "open", "half", "newline", "synced"])
@pytest.mark.parametrize("rollover", [True, False])
def test_crash(tmp_path, stage, rollover):
    write(tmp_path, 1)
    (path,) = tmp_path.glob("*.jsonl")
    if rollover:
        day = datetime.now(UTC).date() - timedelta(days=1)
        path.rename(tmp_path / f"audit-{day}.jsonl")
    run_crash(tmp_path, stage)
    assert bool(verify(tmp_path).unfinished) == (stage == "half")
    write(tmp_path, 1)
    assert verify(tmp_path).count == 2 + int(stage in ("newline", "synced"))
    assert len(list(tmp_path.glob("*.jsonl"))) == 1 + int(rollover)


def test_clock_and_incomplete_prior_day(tmp_path):
    write(tmp_path, 1)
    (path,) = tmp_path.glob("*.jsonl")
    today = datetime.now(UTC).date()
    with path.open("ab") as stream:
        stream.write(b"{" * 20000)
    path.rename(tmp_path / f"audit-{today - timedelta(days=1)}.jsonl")
    write(tmp_path, 1)
    future = path.rename(tmp_path / f"audit-{today + timedelta(days=1)}.jsonl")
    write(tmp_path, 1)
    assert len(future.read_bytes().splitlines()) == 2
    assert verify(tmp_path).count == 3


@pytest.mark.parametrize("partial", [True, False])
def test_disk_full(tmp_path, monkeypatch, partial, caplog):
    write(tmp_path, 1)
    before = records(tmp_path)
    original = journal._write

    def fail(stream, data):
        if partial:
            stream.write(data[: len(data) // 2])
        else:
            original(stream, data)
        raise OSError(errno.ENOSPC, "Disk full")

    monkeypatch.setattr(journal, "_write", fail)
    body = json.loads(send(tmp_path)["text"])
    assert body["code"] == "error" and body["rows"] == []
    assert "Disk full" in caplog.text
    assert records(tmp_path) == before
    assert verify(tmp_path).unfinished is None


def test_sync_before_release(tmp_path, monkeypatch):
    write(tmp_path, 1)
    synced = []
    original = durability.sync

    def observe(fd):
        original(fd)
        synced.append(len(records(tmp_path)))

    monkeypatch.setattr(durability, "sync", observe)
    write(tmp_path, 1)
    assert synced == [2]
