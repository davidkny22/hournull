# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import os
import stat
from types import SimpleNamespace
from uuid import UUID

import pytest

from hournull import durability, store
from hournull.store import writer

from .test_store import ALL, SEARCH, event


def test_replay_after_rename(tmp_path):
    backend = store.DuckDBBackend(tmp_path)
    generation = tmp_path / "_generation"
    batch = backend.stage("web", [event()])
    tmp = tmp_path / batch.staged[0]
    target = tmp.rename(tmp.with_suffix(""))
    backend.publish(batch.staged)
    first = UUID(generation.read_text())
    assert backend.open_readonly().run(SEARCH, ALL).total_matched == 1
    backend.publish([])
    assert UUID(generation.read_text()) == first
    target.chmod(stat.S_IWRITE | stat.S_IREAD)
    target.unlink()
    backend.publish(batch.staged)
    assert UUID(generation.read_text()) != first
    assert not target.exists()


@pytest.mark.parametrize("context", [False, True])
def test_directory_sync(tmp_path, monkeypatch, context):
    backend = store.DuckDBBackend(tmp_path)
    calls = []
    original = durability.sync
    directory = object()
    opened = []

    def open_folder(path, flags):
        opened.append(path)
        return directory

    def sync(fd):
        if fd is directory:
            folder = opened[-1]
            calls.append((folder, sorted(p.suffix for p in folder.glob("*.parquet*"))))
        else:
            original(fd)

    monkeypatch.setattr(
        writer,
        "os",
        SimpleNamespace(
            name="posix",
            open=open_folder,
            close=lambda fd: opened.pop(),
            O_RDONLY=os.O_RDONLY,
        ),
    )
    monkeypatch.setattr(durability, "sync", sync)
    if context:
        backend.replace_context("web", [])
    else:
        backend.publish(backend.stage("web", [event()]).staged)
    folder = next(tmp_path.rglob("*.parquet")).parent
    assert [suffixes for path, suffixes in calls if path == folder] == [[".tmp"], [".parquet"]]
    assert not opened


@pytest.mark.parametrize("name", ["Web", "web-context", "a.b", "a b", "é", "", "a\n"])
@pytest.mark.parametrize("method", ["stage", "replace_context"])
def test_dataset_names(tmp_path, name, method):
    backend = store.DuckDBBackend(tmp_path)
    with pytest.raises(ValueError, match=r"a-z.*0-9.*-.*_.*-context"):
        getattr(backend, method)(name, [])
    assert not list(tmp_path.iterdir())


def test_public_validator():
    assert store.validate_dataset_name("web-1_a") == "web-1_a"
    with pytest.raises(ValueError):
        store.validate_dataset_name("Web")
