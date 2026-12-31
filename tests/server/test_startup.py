# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
import os
import stat
from importlib.metadata import EntryPoint

import pytest

from hournull import plugins
from hournull.cli import main
from hournull.server import open_server
from hournull.store import database
from hournull.store.contract import ContextRecord

from .conftest import TWO_SCOPES, publish


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[auth]\nmode="idp"', "server.public_url"),
        ('[server]\nhttp_bind="0.0.0.0:8740"', "server.tls_cert"),
        ('[server]\nhttp_bind="127.0.0.1"', "server.http_bind"),
        ('[server]\nhttp_bind="wrong"', "server.http_bind"),
        ('[server]\ntls_cert="absent.pem"\ntls_key="absent.key"', "server.tls_cert"),
        ('[server]\ntls_cert="test"', "server.tls_key"),
        ('[server]\naudit_dir="hournull-data/audit"', "server.audit_dir"),
        ('[server]\nspill_dir="hournull-data"', "server.spill_dir"),
        ('[server]\npublic_url="invalid"', "server.public_url"),
        ('[auth]\nmode="idp"\n[server]\npublic_url="https://local.test"', "auth.idp.issuer"),
    ],
)
def test_refusal(setup, capsys, text, message, monkeypatch):
    from hournull.server import transport

    monkeypatch.setattr(transport.uvicorn, "run", lambda *a, **kw: pytest.fail("Started HTTP."))
    path, _ = setup
    path.write_text(text)
    assert main(["serve", "--http", "--config", str(path)]) == 2
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("name", ["token", "idp", "stdio"])
def test_reserved(setup, name, monkeypatch, capsys):
    point = EntryPoint(name=name, group="hournull.verifiers", value="test:verifier")
    monkeypatch.setattr(plugins, "entry_points", lambda: [point])
    assert main(["serve", "--http", "--config", str(setup[0])]) == 2
    assert f"hournull.verifiers.{name} is reserved" in capsys.readouterr().err


def test_storage_refusals(setup, capsys, monkeypatch, caplog):
    path, store = setup
    args = ["serve", "--http", "--config", str(path)]
    with monkeypatch.context() as m:
        m.setattr(os, "getuid", lambda: 0, raising=False)
        assert main(args) == 2
        assert "root" in capsys.readouterr().err
    part = publish(store)
    part.chmod(stat.S_IREAD | stat.S_IWRITE)
    assert main(args) == 1
    assert "read-only" in capsys.readouterr().err
    part.chmod(stat.S_IREAD)

    def failed(*args):
        raise RuntimeError("private engine detail")

    monkeypatch.setattr(database, "_prove", failed)
    assert main(args) == 1
    message = capsys.readouterr().err
    assert "Check --snapshot, --variant and store.path." in message and "private" not in message
    assert "private engine detail" in caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "http://keys.invalid/jwks",
        "http://localhost.example/keys",
        "http://192.0.2.1/keys",
        "http://localhost@keys.invalid/keys",
    ],
)
def test_insecure_keys(setup, url, monkeypatch, capsys):
    from hournull.server import transport

    monkeypatch.setattr(transport.uvicorn, "run", lambda *a, **kw: pytest.fail("Started HTTP."))
    path, _ = setup
    path.write_text(f"""
[server]
public_url="https://service.invalid"
[auth]
mode="idp"
[auth.idp]
issuer="local"
jwks_url="{url}"
""")
    assert main(["serve", "--http", "--config", str(path)]) == 2
    error = capsys.readouterr().err
    assert "auth.idp.jwks_url" in error and "HTTPS" in error


def test_missing_key_file(setup, capsys):
    path, _ = setup
    path.with_name("cert.pem").touch()
    path.write_text('[server]\ntls_cert="cert.pem"\ntls_key="missing.key"')
    assert main(["serve", "--http", "--config", str(path)]) == 2
    assert "server.tls_key" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "nt", reason="Only Windows resolves paths in this way.")
def test_spill_parent_created_during_resolution(setup, monkeypatch):
    import ntpath
    from pathlib import Path

    from hournull.config import load_config
    from hournull.server import open_backend

    path, _ = setup
    cfg = load_config(path)
    folder = cfg.server.spill_dir / "reader"
    resolve = ntpath._getfinalpathname

    def concurrent_creation(name):
        try:
            return resolve(name)
        except OSError:
            if Path(name) == folder and not folder.parent.exists():
                # Another server creates the parent after the initial failed lookup.
                folder.parent.mkdir(parents=True)
            raise

    monkeypatch.setattr(ntpath, "_getfinalpathname", concurrent_creation)
    reader, _ = open_backend(cfg, path, "clean", None)
    assert reader.schema(cfg.scopes["reader"]).datasets == ()
    assert folder.resolve(strict=True) == folder


@pytest.mark.parametrize(
    ("option", "value"), [("--variant", "poison-test"), ("--snapshot", "parts.json")]
)
def test_registered_store_options(setup, monkeypatch, capsys, option, value):
    from hournull.server import transport
    from tests.conformance.command import install

    path, _ = setup
    install(path.parent)
    monkeypatch.syspath_prepend(str(path.parent))
    path.write_text('[store]\nbackend="plain"\n')
    monkeypatch.setattr(transport, "http", lambda *args: pytest.fail("Started HTTP."))
    assert main(["serve", "--config", str(path), "--http", option, value]) == 2
    message = capsys.readouterr().err
    assert option in message and "built-in store" in message


def test_repeated_yaml_rules(setup, monkeypatch, capsys):
    from hournull.server import open_server, transport

    path, _ = setup
    path.write_text(path.read_text() + 'annotate_rules="rules.yaml"\n')
    rules = path.with_name("rules.yaml")
    rules.write_text("version: 1\npatterns: [warning]\nurls: []\n")
    open_server(path)
    stamp = rules.stat().st_mtime_ns
    rules.write_text("version: 1\npatterns: [warning]\nurls: []\npatterns: []\n")
    os.utime(rules, ns=(stamp, stamp + 1_000_000_000))
    monkeypatch.setattr(transport.uvicorn, "run", lambda *a, **kw: pytest.fail("Started HTTP."))
    assert main(["serve", "--http", "--config", str(path)]) == 2
    message = capsys.readouterr().err
    assert (
        "annotate_rules" in message
        and "The key 'patterns' on line 4 repeats the one on line 2. Combine them into one."
        in message
    )


def test_datasets_without_logs(setup, caplog):
    path, store = setup
    parts = [publish(store)]
    snapshot = path.with_name("snapshot.json")

    def warnings(text, cls="*", **options):
        path.write_text(text.replace('"*"', f'"{cls}"') if cls != "*" else text)
        caplog.clear()
        open_server(path, **options)
        return [record.getMessage() for record in caplog.records]

    assert not warnings('[scopes.reader]\ndatasets=["*"]\nclasses=["*"]\n')
    misspelled = TWO_SCOPES.replace('"private"', '"logs", "lgos", "olgs"')
    snapshot.write_text(json.dumps([p.relative_to(store.root).as_posix() for p in parts]))
    for options in ({}, {"snapshot": snapshot}):
        line, other = warnings(misspelled, **options)
        assert "Scope other" in line and "'lgos'" in line and "'olgs'" in other
        assert "scopes.other.datasets" in line and "scopes.other.classes" in line
    # Context alone, and logs of other classes, look just as empty to the agent.
    store.replace_context("lgos", [ContextRecord(kind="service", name="web")])
    assert len(warnings(misspelled)) == 2
    one = '[scopes.reader]\ndatasets=["logs"]\nclasses=["*"]\n'
    assert not warnings(one)
    assert "'logs'" in warnings(one, cls="http_activity")[0]
