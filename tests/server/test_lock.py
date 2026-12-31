# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import errno
import json
import os
import stat
import threading
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
from pathlib import Path

import duckdb
import pytest

from hournull.config import ConfigError
from hournull.config.schema import Scope
from hournull.ocsf import get_class
from hournull.server import open_server
from hournull.store import database, spill
from hournull.store import reader as reader_module
from hournull.store.contract import ContextRecord, ValidatedSQL
from hournull.store.locks import Busy, exclusive

from .conftest import SEARCH, TWO_SCOPES, publish


def _use_temporary_files(db):
    """Run a query that does not fit into 60 MB, and return the folder with DuckDB's files."""
    query = "select count(*) from (select distinct i, md5(i::text) from range(1500000) t(i))"
    assert db.execute(query).fetchone() == (1500000,)
    (folder,) = db.execute("select current_setting('temp_directory')").fetchone()
    assert list(Path(folder).iterdir())
    return Path(folder)


def test_temporary_files_of_two_servers(setup):
    path, store = setup
    publish(store)
    path.write_text('[scopes.reader]\ndatasets=["*"]\nclasses=["*"]\nmax_memory="60MB"')
    folders = []
    for _ in range(2):
        cfg, reader = open_server(path)
        with reader._instance(cfg.scopes["reader"]) as (db, _):
            folders.append(_use_temporary_files(db))
    assert folders[0] != folders[1]
    assert {f.parent for f in folders} == {(cfg.server.spill_dir / "reader").resolve()}


def test_temporary_files_without_a_server(setup, monkeypatch):
    path, store = setup
    publish(store)
    monkeypatch.setattr(reader_module, "gettempdir", lambda: str(path.parent))
    reader = store.open_readonly()
    with reader._instance(Scope(("*",), ("*",), max_memory="60MB")) as (db, _):
        assert _use_temporary_files(db).parent == path.parent


def test_temporary_files_of_other_servers(setup):
    path, store = setup
    publish(store)
    path.write_text('[scopes.reader]\ndatasets=["*"]\nclasses=["*"]\nmax_memory="60MB"')
    spill = path.parent / "hournull-spill"
    for name in ("hournull-killed", "hournull-running"):
        (spill / "reader" / f"{name}-1").mkdir(parents=True)
        (spill / "reader" / f"{name}-1" / "data.tmp").write_bytes(b"x")
        (spill / f"{name}.lock").touch()
    (spill / "reader" / "notes").mkdir()
    with exclusive(spill / "hournull-running.lock"):
        first = open_server(path)
        assert {f.name for f in (spill / "reader").iterdir()} == {"hournull-running-1", "notes"}
        (own,) = set(spill.glob("hournull-*.lock")) - {spill / "hournull-running.lock"}
        with pytest.raises(Busy), exclusive(own):
            pass
    cfg, reader = first
    with reader._instance(cfg.scopes["reader"]) as (db, _):
        folder = _use_temporary_files(db)
        open_server(path)
        assert list(folder.iterdir())
    assert not (spill / "reader" / "hournull-running-1").exists()


def test_temporary_files_that_cannot_be_removed(tmp_path, monkeypatch):
    folder = tmp_path / "reader" / "hournull-killed-1"
    folder.mkdir(parents=True)
    lock = tmp_path / "hournull-killed.lock"
    lock.touch()
    with monkeypatch.context() as patch:
        patch.setattr(spill.shutil, "rmtree", lambda *args, **kwargs: None)
        spill.claim(tmp_path)
    assert folder.exists() and lock.exists()
    spill.claim(tmp_path)
    assert not folder.exists() and not lock.exists()


def test_servers_that_start_together(tmp_path, monkeypatch):
    """Let one server look for free lock files while another has made its own and not locked it."""
    made, taken, tried = threading.Event(), threading.Event(), threading.Event()
    real = spill.exclusive

    @contextmanager
    def slow(path, **options):
        server = threading.current_thread() if path.stem.startswith("hournull-") else None
        if server is first:
            path.touch()
            made.set()
            taken.wait(1)
        try:
            with real(path, **options):
                if server is second:
                    taken.set()
                    tried.wait(1)
                yield
        finally:
            if server is first:
                tried.set()

    names = []
    first = threading.Thread(target=lambda: names.append(spill.claim(tmp_path)))
    second = threading.Thread(target=lambda: names.append(spill.claim(tmp_path)))
    monkeypatch.setattr(spill, "exclusive", slow)
    first.start()
    assert made.wait(10)
    second.start()
    first.join(10)
    second.join(10)
    assert len(names) == 2
    for name, _ in names:
        with pytest.raises(Busy), real(tmp_path / f"{name}.lock"):
            pass


def test_server_without_a_lock(tmp_path, monkeypatch):
    real = spill.exclusive

    @contextmanager
    def refused(path, **options):
        with real(path, **options):
            if path.stem.startswith("hournull-"):
                raise OSError(errno.ENOLCK, "No locks available")
            yield

    monkeypatch.setattr(spill, "exclusive", refused)
    spill.claim(tmp_path)
    assert not list(tmp_path.glob("hournull-*.lock"))


def test_lock(setup):
    path, store = setup
    path.write_text(
        '[scopes.reader]\ndatasets=["logs"]\nclasses=["dns_activity"]\nmax_spill="32MiB"'
    )
    own = publish(store)
    other = publish(store, "private")
    hidden = publish(store, "logs", "http_activity")
    beside = path.with_name("data.csv")
    beside.write_text("x\n1\n")
    fresh = path.with_name("fresh.csv")
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    assert reader.run(SEARCH, scope).total_matched == 1
    with reader._instance(scope) as (db, _):
        assert db.execute("select current_setting('TimeZone')").fetchone() == ("UTC",)
        assert db.execute("select current_setting('allowed_paths')").fetchone() == (
            [own.as_posix()],
        )
        expected_spill = db.execute(
            "SELECT parse_formatted_bytes(?)", [scope.max_spill]
        ).fetchone()[0]
        setting = db.execute("SELECT current_setting('max_temp_directory_size')").fetchone()[0]
        assert "%" not in setting, setting
        actual_spill = db.execute("SELECT parse_formatted_bytes(?)", [setting]).fetchone()[0]
        assert actual_spill == expected_spill
        for setting in ("autoinstall_known_extensions", "autoload_known_extensions"):
            assert db.execute("SELECT current_setting(?)", [setting]).fetchone() == (False,)
        for name in (path, beside, other, hidden):
            for spelling in {str(name), name.as_posix(), str(name).swapcase()}:
                with pytest.raises(duckdb.PermissionException, match=r"disabled by configuration"):
                    db.execute("select * from read_blob(?)", [spelling]).fetchall()
        for name in (fresh, beside, own):
            with pytest.raises(duckdb.Error, match=r"disabled by configuration|denied|Permission"):
                db.execute("copy (select 1) to ? (format csv)", [str(name)])
        assert not fresh.exists() and beside.read_text() == "x\n1\n"
        assert db.execute("select count(*) from events").fetchone() == (1,)
        for query in (
            "INSTALL httpfs",
            "LOAD httpfs",
            "ATTACH 'http://127.0.0.1:1/no.db' AS blocked",
            "SELECT * FROM read_csv('http://127.0.0.1:1/data.csv')",
        ):
            with pytest.raises(duckdb.Error, match=r"disabled|requires the extension httpfs"):
                db.execute(query).fetchall()
        with pytest.raises(duckdb.PermissionException, match=r"disabled by configuration"):
            db.execute("ATTACH '" + str(fresh).replace("'", "''") + "' AS blocked")
        assert not fresh.exists()
        for setting in (
            "TimeZone='Europe/London'",
            "allowed_paths=[]",
            "temp_directory='elsewhere'",
            "memory_limit='1GB'",
            "max_temp_directory_size='1GB'",
            "enable_external_access=true",
            "autoinstall_known_extensions=true",
            "autoload_known_extensions=true",
            "lock_configuration=false",
        ):
            with pytest.raises(duckdb.InvalidInputException, match="configuration has been locked"):
                db.execute("SET " + setting)


@pytest.mark.parametrize(("active", "idle"), [("a", "b"), ("b", "a")])
def test_scoped_spill(setup, monkeypatch, active, idle):
    path, _ = setup
    # Keep DuckDB's default .tmp directory separate from the configuration file.
    monkeypatch.chdir(path.parent)
    budget = 64 * 1024**2
    path.write_text(
        '[server]\nspill_dir="overflow"\n'
        + "".join(f'[scopes.{name}]\nsql=true\nmax_memory="{budget}B"\n' for name in ("a", "b"))
    )
    cfg, reader = open_server(path)
    scope = cfg.scopes[active]
    own, other = (cfg.server.spill_dir / name for name in (active, idle))
    # The window keeps twice the budget in eight-byte values until it knows the total.
    count = 2 * budget // 8
    query = ValidatedSQL(
        "SELECT i, sum(i) OVER () AS total "  # noqa: S608
        f"FROM range({count}) t(i) LIMIT 1"
    )
    spilled = False
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(reader.run_sql, query, scope)
        while not pending.done():
            assert not any(other.iterdir())
            if any(p.is_file() for p in own.rglob("*")) and not pending.done():
                spilled = True
            # Sample every millisecond without keeping a CPU busy between samples.
            wait([pending], timeout=0.001)
        result = pending.result()
    assert result.rows[0]["total"] == count * (count - 1) // 2
    assert spilled
    assert not any(other.iterdir())


def test_scopes(setup):
    path, store = setup
    rows = {"a": "dns_activity", "b": "http_activity"}
    path.write_text(
        "".join(
            f'[scopes.{ds}]\ndatasets=["{ds}"]\nclasses=["{cls}"]\nsql=true\n'
            for ds, cls in rows.items()
        )
    )
    for ds in rows:
        for cls in rows.values():
            publish(store, ds, cls)
        store.replace_context(ds, [ContextRecord("service", name=ds)])
    cfg, reader = open_server(path)
    for ds, scope in cfg.scopes.items():
        result = reader.run_sql(
            ValidatedSQL("select dataset,class_uid,name from events,context"), scope
        )
        assert result.rows == [dict(dataset=ds, class_uid=get_class(rows[ds]).uid, name=ds)]


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        ("spill_dir", "hournull-data/nested"),
        ("audit_dir", "hournull-data"),
        ("http_bind", "0.0.0.0:8740"),
        ("http_bind", "[::]:8740"),
    ],
)
def test_reject_config(setup, setting, value):
    path, _ = setup
    path.write_text(f'[server]\n{setting}="{value}"')
    with pytest.raises(ConfigError, match="tls_cert" if setting == "http_bind" else setting):
        open_server(path)


def test_root(setup, monkeypatch):
    monkeypatch.setattr(os, "getuid", lambda: 0, raising=False)
    with pytest.raises(ConfigError, match="root"):
        open_server(setup[0])


def test_writable(setup):
    path, store = setup
    publish(store).chmod(stat.S_IWRITE | stat.S_IREAD)
    with pytest.raises(PermissionError, match="read-only"):
        open_server(path)


def test_writable_part_of_one_scope(setup):
    path, store = setup
    path.write_text(TWO_SCOPES)
    publish(store)
    publish(store, "private").chmod(stat.S_IWRITE | stat.S_IREAD)
    with pytest.raises(PermissionError, match="read-only"):
        open_server(path)


def test_missing_part_of_one_scope(setup):
    path, store = setup
    path.write_text(TWO_SCOPES)
    own, other = publish(store), publish(store, "private")
    snapshot = path.with_name("snapshot.json")
    snapshot.write_text(json.dumps([p.relative_to(store.root).as_posix() for p in (own, other)]))
    other.chmod(stat.S_IWRITE | stat.S_IREAD)
    other.unlink()
    with pytest.raises(FileNotFoundError):
        open_server(path, snapshot=snapshot)


@pytest.mark.parametrize("probe", ["read_csv", "INSTALL"])
@pytest.mark.parametrize("outcome", [None, duckdb.IOException, duckdb.PermissionException])
def test_proof_stops_start(setup, monkeypatch, probe, outcome):
    original = database._prove

    class Substitute:
        def execute(self, query, args):
            if probe in query:
                if outcome:
                    raise outcome("A different error.")
                return self
            return db.execute(query, args)

        def fetchall(self):
            return []

    def prove(connection, path):
        nonlocal db
        db = connection
        original(Substitute(), path)

    db = None
    monkeypatch.setattr(database, "_prove", prove)
    with pytest.raises(outcome or RuntimeError):
        open_server(setup[0])


def test_class_filter_and_empty_columns(setup):
    path, store = setup
    path.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["dns_activity"]')
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]

    def columns(db):
        return [db.execute("describe events").fetchall(), db.execute("describe context").fetchall()]

    with reader._instance(scope) as (db, _):
        empty = columns(db)
        assert not db.execute("select * from events").fetchall()
        assert not db.execute("select * from context").fetchall()
    own = publish(store)
    wrong = publish(store, "logs", "http_activity")
    misplaced = own.with_name(wrong.name)
    misplaced.write_bytes(wrong.read_bytes())
    misplaced.chmod(stat.S_IREAD)
    store.replace_context("logs", [ContextRecord("service", name="app")])
    with reader._instance(scope) as (db, _):
        assert columns(db) == empty
        assert db.execute("select class_uid from events").fetchall() == [
            (get_class("dns_activity").uid,)
        ]
    assert reader.run(SEARCH, scope).total_matched == 1


def test_link_redirect(setup):
    path, store = setup
    path.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["*"]')
    own = publish(store)
    other = publish(store, "private")
    link = own.with_name(other.name)
    try:
        link.symlink_to(other)
    except OSError:
        # Exercise the same resolved path on hosts without link privileges.
        from unittest.mock import patch

        resolve = Path.resolve

        def redirect(self, *args, **kwargs):
            return other if self == own else resolve(self, *args, **kwargs)

        with patch.object(Path, "resolve", redirect), pytest.raises(ValueError, match="redirect"):
            open_server(path)
    else:
        with pytest.raises(ValueError, match="redirect"):
            open_server(path)
