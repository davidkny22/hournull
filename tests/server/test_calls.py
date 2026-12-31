# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import errno
import json
import os
import stat
import weakref
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from threading import Barrier
from time import monotonic

import pytest

from hournull import shared_files
from hournull.server import open_server
from hournull.store import database, writer
from hournull.store.compaction import maintain_partitions
from hournull.store.contract import ValidatedSQL

from .conftest import SEARCH, TWO_SCOPES, publish, sample


def test_generation(setup, monkeypatch):
    path, store = setup
    original = database.parts

    def publish_after_list(*args):
        files = original(*args)
        monkeypatch.setattr(database, "parts", original)
        publish(store)
        return files

    monkeypatch.setattr(database, "parts", publish_after_list)
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    assert reader.run(SEARCH, scope).total_matched == 1
    with reader._instance(scope) as (old, _):
        ref = weakref.ref(reader._database(scope)._current)
        publish(store)
        assert reader.run(SEARCH, scope).total_matched == 2
        assert old.execute("select count(*) from events").fetchone() == (1,)
        assert ref() is not None
    assert ref() is None


@pytest.mark.parametrize("variant", ["clean", "poison-example"])
def test_frozen(setup, variant, monkeypatch):
    path, store = setup
    part = publish(store)
    rel = part.relative_to(store.root)
    manifest = path.with_name("files.json")
    manifest.write_text(json.dumps([rel.as_posix()]))
    if variant != "clean":
        overlay = store.root / "_overlay" / variant / rel
        overlay.parent.mkdir(parents=True)
        overlay.write_bytes(part.read_bytes())
        overlay.chmod(stat.S_IREAD)
        part = overlay
    cfg, reader = open_server(path, variant=variant, snapshot=manifest)
    scope = cfg.scopes["reader"]
    publish(store)
    monkeypatch.setattr(database, "parts", lambda *_: pytest.fail("Unexpected rebuild."))
    assert reader.run(SEARCH, scope).total_matched == 1
    with reader._instance(scope) as (db, _):
        assert db.execute("select current_setting('allowed_paths')").fetchone() == (
            [part.as_posix()],
        )


@pytest.mark.parametrize(
    "folder", ["", "dataset=logs", "class=dns_activity", "dataset=logs-context"]
)
def test_unlisted_folder(setup, unanswered, folder):
    path, store = setup
    store.replace_context("logs", [])
    publish(store)
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    assert reader.run(SEARCH, scope).total_matched == 1
    publish(store)
    with unanswered(folder or store.root.name, listing=True), pytest.raises(OSError):
        reader.run(SEARCH, scope)
    assert reader.run(SEARCH, scope).total_matched == 2


def test_folder_in_use(setup, monkeypatch):
    path, store = setup
    publish(store)
    cfg, reader = open_server(path)
    scandir, refused = os.scandir, []

    def scan(folder="."):
        # Windows refuses a folder for a moment while another process deletes in it.
        if Path(folder).name == "class=dns_activity" and not refused:
            refused.append(folder)
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return scandir(folder)

    publish(store)
    monkeypatch.setattr(os, "scandir", scan)
    assert reader.run(SEARCH, cfg.scopes["reader"]).total_matched == 2 and refused


def test_unanswered_overlay(setup, monkeypatch):
    path, store = setup
    rel = publish(store).relative_to(store.root)
    manifest = path.with_name("files.json")
    manifest.write_text(json.dumps([rel.as_posix()]))
    overlay = store.root / "_overlay/poison-example" / rel
    overlay.parent.mkdir(parents=True)
    overlay.write_bytes((store.root / rel).read_bytes())
    overlay.chmod(stat.S_IREAD)
    original = Path.stat

    def silent(file, **kwargs):
        if "_overlay" in file.parts:
            raise OSError(errno.ETIMEDOUT, "No answer.")
        return original(file, **kwargs)

    # Python 3.14 and later answer False where the system gives an error.
    monkeypatch.setattr(Path, "is_file", lambda file: "_overlay" not in file.parts)
    monkeypatch.setattr(Path, "stat", silent)
    with pytest.raises(OSError, match="No answer"):
        open_server(path, variant="poison-example", snapshot=manifest)


def test_budget(setup):
    path, store = setup
    path.write_text(path.read_text() + "max_seconds=1\n")
    publish(store)
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    # A trillion pairs keep the aggregate busy beyond the one-second budget.
    query = ValidatedSQL("select sum(hash(a.i,b.i)) from range(1000000) a(i),range(1000000) b(i)")
    start = monotonic()
    with pytest.raises(TimeoutError):
        reader.run_sql(query, scope)
    elapsed = monotonic() - start
    assert elapsed >= scope.max_seconds
    assert reader.run(SEARCH, scope).total_matched == 1


def test_build_uses_budget(setup, monkeypatch):
    path, store = setup
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    publish(store)
    original = database.parts

    def slow(*args):
        # Advance both clocks during the rebuild without blocking the worker.
        def after_build():
            return monotonic() + scope.max_seconds

        monkeypatch.setattr("hournull.store.reader.monotonic", after_build)
        monkeypatch.setattr("hournull.store.watchdog.monotonic", after_build)
        return original(*args)

    monkeypatch.setattr(database, "parts", slow)
    with pytest.raises(TimeoutError):
        reader.run(SEARCH, scope)


def test_concurrent_publication(setup):
    path, store = setup
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    calls = 50
    batches = [store.stage("logs", [sample()]).staged for _ in range(calls)]
    barrier = Barrier(2, timeout=scope.max_seconds)

    def write(batch):
        barrier.wait()
        store.publish(batch)

    with ThreadPoolExecutor(max_workers=1) as pool:
        for i, batch in enumerate(batches):
            worker = pool.submit(write, batch)
            barrier.wait()
            try:
                result = reader.run(SEARCH, scope)
            finally:
                worker.result(timeout=scope.max_seconds)
            assert result.total_matched in (i, i + 1)
    assert reader.run(SEARCH, scope).total_matched == calls


@pytest.mark.slow
def test_rebuild(setup):
    path, store = setup
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    template = publish(store)
    previous = 1
    for n in (1, 60, 2000):
        for i in range(previous, n):
            target = template.with_name(f"part-{i}.parquet")
            target.write_bytes(template.read_bytes())
            target.chmod(stat.S_IREAD)
        previous = n
        writer.bump_generation(store.root)
        start = monotonic()
        reader.schema(scope)
        elapsed = monotonic() - start
        assert reader.run(SEARCH, scope).total_matched == n
        print(f"Rebuild over {n} files took {elapsed:.6f}s.")


@pytest.mark.parametrize(
    "dataset,cls,folder",
    [
        ("private", "dns_activity", "dataset=private"),
        ("logs", "http_activity", "class=http_activity"),
        ("private", "dns_activity", "dataset=private-context"),
    ],
)
def test_ungranted_folder_is_not_listed(setup, unanswered, dataset, cls, folder):
    path, store = setup
    path.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["dns_activity"]')
    store.replace_context(dataset, [])
    publish(store, dataset, cls)
    publish(store)
    with unanswered(folder, listing=True):
        cfg, reader = open_server(path)
        assert reader.run(SEARCH, cfg.scopes["reader"]).total_matched == 1


def test_unlisted_folder_of_one_scope(setup, unanswered, caplog):
    path, store = setup
    path.write_text(TWO_SCOPES)
    publish(store)
    publish(store, "private")
    with unanswered("dataset=private", listing=True):
        cfg, reader = open_server(path)
        assert "other" in caplog.text
        assert reader.run(SEARCH, cfg.scopes["reader"]).total_matched == 1
        with pytest.raises(OSError):
            reader.run(SEARCH, cfg.scopes["other"])
    assert reader.run(SEARCH, cfg.scopes["other"]).total_matched == 1
    with unanswered(store.root.name, listing=True), pytest.raises(OSError):
        open_server(path)


@pytest.mark.parametrize("hidden", ["dataset", "class"])
def test_ungranted_part_is_not_resolved(setup, monkeypatch, hidden):
    from pathlib import Path

    path, store = setup
    path.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["dns_activity"]')
    own = publish(store)
    other = (
        publish(store, "private")
        if hidden == "dataset"
        else publish(store, "logs", "http_activity")
    )
    snapshot = path.with_name("snapshot.json")
    snapshot.write_text(json.dumps([p.relative_to(store.root).as_posix() for p in (own, other)]))
    original = Path.resolve
    other.chmod(stat.S_IREAD | stat.S_IWRITE)
    other.unlink()

    def resolve(self, *args, **kwargs):
        if self == other:
            raise FileNotFoundError("The ungranted file disappeared.")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)
    cfg, reader = open_server(path, snapshot=snapshot)
    assert reader.run(SEARCH, cfg.scopes["reader"]).total_matched == 1


def test_granted_part_must_exist(setup):
    path, store = setup
    path.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["dns_activity"]')
    kept, lost = publish(store), publish(store)
    snapshot = path.with_name("snapshot.json")
    snapshot.write_text(json.dumps([p.relative_to(store.root).as_posix() for p in (kept, lost)]))
    lost.chmod(stat.S_IREAD | stat.S_IWRITE)
    lost.unlink()
    with pytest.raises(FileNotFoundError):
        open_server(path, snapshot=snapshot)


@contextmanager
def closed(path):
    """Keep every program from opening a file, by a lock on Windows and by its mode elsewhere.

    Give a function that ends this early.
    """
    if os.name != "nt":
        if os.geteuid() == 0:
            pytest.skip("Root can open every file.")
        mode = path.stat().st_mode
        path.chmod(0)
        try:
            yield lambda: path.chmod(mode)
        finally:
            path.chmod(mode)
        return
    import ctypes

    system = ctypes.WinDLL("kernel32", use_last_error=True)
    system.CreateFileW.restype = ctypes.c_void_p
    read, share_nothing, open_existing = 0x80000000, 0, 3
    handle = system.CreateFileW(str(path), read, share_nothing, None, open_existing, 0, None)
    assert handle != ctypes.c_void_p(-1).value, ctypes.WinError(ctypes.get_last_error())
    held = [handle]

    def release():
        if held:
            system.CloseHandle(ctypes.c_void_p(held.pop()))

    try:
        yield release
    finally:
        release()


def test_closed_file_of_one_scope(setup, caplog):
    path, store = setup
    path.write_text(TWO_SCOPES)
    publish(store)
    private = publish(store, "private")
    with closed(private):
        cfg, reader = open_server(path)
        assert "other" in caplog.text and private.name in caplog.text
        assert reader.run(SEARCH, cfg.scopes["reader"]).total_matched == 1
        with pytest.raises(PermissionError):
            reader.run(SEARCH, cfg.scopes["other"])
    assert reader.run(SEARCH, cfg.scopes["other"]).total_matched == 1


def test_file_that_is_closed_for_a_moment(setup, monkeypatch):
    path, store = setup
    path.write_text(TWO_SCOPES)
    publish(store)
    private = publish(store, "private")
    original = Path.open

    with closed(private) as reopen:

        def opening(self, *args, **kwargs):
            # The program that holds the file lets go once hournull looks for the reason.
            if self == private:
                reopen()
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "open", opening)
        cfg, reader = open_server(path)
        for scope in cfg.scopes.values():
            assert reader.run(SEARCH, scope).total_matched == 1


def test_closed_file_of_every_scope(setup):
    path, store = setup
    with closed(publish(store)), pytest.raises(PermissionError):
        open_server(path)


@pytest.mark.parametrize("variant", ["clean", "poison-example"])
def test_closed_file_of_a_fixed_list(setup, variant):
    path, store = setup
    path.write_text(TWO_SCOPES)
    parts = [publish(store), publish(store, "private")]
    names = json.dumps([p.relative_to(store.root).as_posix() for p in parts])
    snapshot = None
    if variant == "clean":
        snapshot = path.with_name("snapshot.json")
        snapshot.write_text(names)
    else:
        manifest = store.root / "_overlay" / "manifest.json"
        manifest.parent.mkdir()
        manifest.write_text(names)
    with closed(parts[1]), pytest.raises(PermissionError):
        open_server(path, variant=variant, snapshot=snapshot)


def test_import_does_not_wait_for_closed_files(setup, monkeypatch, capsys):
    _, store = setup
    files = [publish(store), publish(store, "private")]
    monkeypatch.setattr(shared_files, "sleep", lambda _: pytest.fail("It waited for a file."))
    with closed(files[0]), closed(files[1]):
        maintain_partitions(store.root, date.today(), 0, set())
    assert capsys.readouterr().err.count("PermissionError") == 2
