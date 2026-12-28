# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
import stat
import weakref
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from time import monotonic

import pytest

from hournull.server import open_server
from hournull.store import database, writer
from hournull.store.contract import ValidatedSQL

from .conftest import SEARCH, publish, sample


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


@pytest.mark.parametrize("hidden", ["dataset", "class"])
@pytest.mark.parametrize("fixed", [False, True])
def test_ungranted_part_is_not_resolved(setup, monkeypatch, hidden, fixed):
    from pathlib import Path

    path, store = setup
    path.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["dns_activity"]')
    own = publish(store)
    other = (
        publish(store, "private")
        if hidden == "dataset"
        else publish(store, "logs", "http_activity")
    )
    snapshot = path.with_name("snapshot.json") if fixed else None
    if snapshot:
        snapshot.write_text(
            json.dumps([p.relative_to(store.root).as_posix() for p in (own, other)])
        )
    original = Path.resolve
    glob = Path.glob

    def vanish():
        other.chmod(stat.S_IREAD | stat.S_IWRITE)
        other.unlink()

    def listing(self, pattern, **kwargs):
        candidates = tuple(glob(self, pattern, **kwargs))
        if other in candidates and other.exists():
            vanish()
        return iter(candidates)

    if fixed:
        vanish()
    else:
        monkeypatch.setattr(Path, "glob", listing)

    def resolve(self, *args, **kwargs):
        if self == other:
            raise FileNotFoundError("The ungranted file disappeared.")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve)
    cfg, reader = open_server(path, snapshot=snapshot)
    assert reader.run(SEARCH, cfg.scopes["reader"]).total_matched == 1
    assert not other.exists()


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
