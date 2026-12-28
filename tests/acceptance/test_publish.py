# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Query from a separate process throughout publication and compaction."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from time import monotonic

import duckdb

from hournull.config.schema import Scope
from hournull.store import DuckDBBackend
from hournull.store.contract import TypedQuery

from .paths import INGEST, TIMEOUT, live, mutation, run
from .samples import dns


def test_partition_publish_is_atomic(tmp_path):
    store = tmp_path / "hournull-data"
    reader = DuckDBBackend(store).open_readonly()
    scope = Scope(("web",), ("*",))
    query = TypedQuery("search_events")

    def read():
        result = reader.run(query, scope)
        hosts = sorted(row["event"]["query"]["hostname"] for row in result.rows)
        assert not result.truncated and result.total_matched == len(hosts)
        return hosts

    def publish(before, added, *, merge=False):
        after = sorted(before + added)
        source = tmp_path / added[0]
        source.write_text("\n".join(map(dns, added)))
        old = set(store.rglob("part-*.parquet"))
        if merge:
            assert len(old) == 2
        hook = mutation("unfinished") or mutation("disconnect_publish") or "publish"
        phase = ("starting", Event())
        done = Event()

        def observe():
            while not done.is_set():
                start, signal = phase
                merging = merge and not any(store.rglob("merged-*.parquet"))
                existing = {p for p in old if p.exists()}
                try:
                    hosts = read()
                except (duckdb.IOException, duckdb.InvalidInputException) as exc:
                    if (
                        isinstance(exc, duckdb.IOException)
                        and merging
                        and any(not p.exists() and p.name in str(exc) for p in existing)
                    ):
                        continue
                    raise AssertionError("The reader could not query the published parts.") from exc
                assert hosts in (before, after), "The reader saw a partial or repeated part."
                if signal is phase[1]:
                    if start in ("part staged", "merge staged", "merge visible"):
                        assert hosts == before, "The reader saw staged data."
                    elif start == "finished":
                        assert hosts == after, "The published part is missing."
                    signal.set()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(observe)

            def confirm(label):
                nonlocal phase
                checked = Event()
                phase = (label, checked)
                end = monotonic() + TIMEOUT
                while not checked.wait(0.05):
                    if future.done():
                        future.result()
                    assert monotonic() < end, label

            try:
                confirm("starting")
                with live(tmp_path, *INGEST, source.name, hook=hook) as (process, until):
                    labels = ["merge staged", "merge visible"] if merge else []
                    for label in [*labels, "part staged"]:
                        until(label)
                        if label == "merge visible":
                            assert len(list(store.rglob("merged-*.parquet"))) == 1
                            assert all(p.exists() for p in old)
                        confirm(label)
                        if label.endswith("staged"):
                            assert len(list(store.rglob("*.parquet.tmp"))) == 1
                        phase = ("publishing", Event())
                        process.stdin.write("continue\n")
                        process.stdin.flush()
                    assert process.wait(timeout=TIMEOUT) == 0
                confirm("finished")
            finally:
                done.set()
                future.result(timeout=TIMEOUT)
        return after

    assert read() == []
    (tmp_path / "first").write_text(dns("seed"))
    run(tmp_path, *INGEST, "first")
    assert read() == ["seed"]
    before = publish(["seed"], ["blue", "green"])
    publish(before, ["orange", "red", "yellow"], merge=True)


def test_context_publish(tmp_path):
    store = tmp_path / "hournull-data"
    backend = DuckDBBackend(store)
    reader = backend.open_readonly()
    scope = Scope(("web",))
    query = TypedQuery("lookup_context", kind="asset", key="node")

    def check(expected):
        for handle in (reader, backend.open_readonly()):
            result = handle.run(query, scope)
            assert [row["owner"] for row in result.rows] == expected

    before = []
    for owner in ("first", "second"):
        check(before)
        (tmp_path / "context").write_text(
            f"services: []\nassets: [{{host: node, owner: {owner}}}]\nchanges: []"
        )
        with live(tmp_path, *INGEST, "--context", "context", hook="publish") as (process, until):
            until("part staged")
            assert len(list(store.rglob("context-*.parquet.tmp"))) == 1
            check(before)
            process.stdin.write("continue\n")
            process.stdin.flush()
            assert process.wait(timeout=TIMEOUT) == 0
        before = [owner]
        check(before)


def test_search_during_retirement(tmp_path, monkeypatch):
    from datetime import UTC, datetime, timedelta

    from hournull.cli import main
    from hournull.server import open_server
    from hournull.store import compaction
    from tests.store.test_store import event, put

    config = tmp_path / "hournull.toml"
    config.write_text('[scopes.reader]\ndatasets=["web"]\nclasses=["*"]')
    backend = DuckDBBackend(tmp_path / "hournull-data")
    yesterday = datetime.now(UTC) - timedelta(days=1)
    # One part per hour keeps the race reproducible on a small store.
    for i in range(24):
        put(backend, event(i, instant=yesterday.replace(hour=i)), dataset="web")
    cfg, reader = open_server(config)
    scope = cfg.scopes["reader"]
    query = TypedQuery("search_events")
    remove = compaction.remove
    glob = Path.glob
    counts = []

    def retire(root, path):
        if counts:
            return remove(root, path)

        def listing(folder, pattern, **kwargs):
            yield from glob(folder, pattern, **kwargs)
            if folder == root and pattern.endswith("date=*/*.parquet"):
                remove(root, path)

        # Finish one deletion between directory enumeration and metadata reads.
        with monkeypatch.context() as patch:
            patch.setattr(Path, "glob", listing)
            counts.append(reader.run(query, scope).total_matched)
        assert not path.exists()

    monkeypatch.setattr(compaction, "remove", retire)
    assert main([*INGEST, "--config", str(config)]) == 0
    assert counts == [24]
    assert len(list(backend.root.rglob("merged-*.parquet"))) == 1
    assert not list(backend.root.rglob("part-*.parquet"))
    assert reader.run(query, scope).total_matched == 24
