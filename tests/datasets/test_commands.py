# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise the command against a loopback server with controlled responses."""

import hashlib
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from uuid import uuid4

import pytest
import yaml

from hournull.cli import main
from hournull.config.schema import Scope
from hournull.intake.context import records
from hournull.store import DuckDBBackend
from hournull.store.contract import StoredEvent, TypedQuery, ValidatedSQL

from .test_public import DATA

BODY = b"first halfsecond half!"


@pytest.fixture
def public(tmp_path, monkeypatch):
    """Serve small stand-ins for the public files. Yield their contents and the list of requests."""
    requests = []
    bodies = {"botsv1": BODY, "botsv1-winsec": b"security", "invictus-aws": b"cloud"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requests.append(self.path)
            if self.path == "/botsv1":
                self.send_response(302)
                self.send_header("Location", "/logs/botsv1")
                self.end_headers()
                return
            name = self.path.split("/")[-1]
            self.send_response(200)
            self.send_header(
                "Content-Length", str(len(BODY) if name == "botsv1" else len(bodies[name]))
            )
            self.end_headers()
            self.wfile.write(bodies[name])

    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "datasets"
    folder.mkdir()
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        for path in (DATA / "datasets").glob("*.yaml"):
            manifest = yaml.safe_load(path.read_bytes())
            manifest.update(license="Fixture", collected=1999)
            manifest["files"] = [
                dict(
                    dataset=name,
                    profile=profile,
                    url=f"http://127.0.0.1:{server.server_port}/{name}",
                    bytes=len(bodies[name]),
                    sha256=hashlib.sha256(bodies[name]).hexdigest(),
                )
                for profile, names in manifest["profiles"].items()
                for name in names[-1:]
            ]
            (folder / path.name).write_text(yaml.safe_dump(manifest))
        thread = threading.Thread(
            target=server.serve_forever, kwargs=dict(poll_interval=0.05), daemon=True
        )
        thread.start()
        try:
            yield bodies, requests
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_fetch(public, tmp_path, capsys):
    bodies, requests = public
    config = tmp_path / "settings.toml"
    config.write_text('[store]\npath="store"\ncache_dir="cache"\n')
    cmd = ["datasets", "fetch", "--config", str(config)]
    assert main(cmd) == 0
    assert requests == ["/botsv1", "/logs/botsv1", "/invictus-aws"]
    assert capsys.readouterr().err == ""
    target = tmp_path / "cache/botsv1/botsv1"
    assert target.read_bytes() == BODY
    stamp = target.stat().st_mtime_ns
    requests.clear()
    assert main(cmd) == 0
    assert not requests
    assert target.stat().st_mtime_ns == stamp
    assert main([*cmd, "--profile", "windows-security"]) == 0
    assert requests == ["/botsv1-winsec"]
    assert (tmp_path / "cache/botsv1-winsec/botsv1-winsec").read_bytes() == bodies["botsv1-winsec"]
    backend = DuckDBBackend(tmp_path / "store")
    reader = backend.open_readonly()
    for name in ("botsv1", "invictus-aws"):
        scope = Scope(datasets=(name,), classes=("*",))
        rows = records(DATA / "context" / f"{name}.yaml")
        assets = {r.host: r for r in rows if r.kind == "asset"}
        inventory = reader.run_sql(
            ValidatedSQL("SELECT * FROM context WHERE kind='asset'"),
            Scope(datasets=(name,), classes=("*",), sql=True, max_rows=len(assets)),
        )
        assert not inventory.truncated
        assert {item["host"] for item in inventory.rows} == assets.keys()
        for item, flags in zip(inventory.rows, inventory.flagged, strict=True):
            expected = assets[item["host"]]
            assert "owner" in flags
            for field in ("ip", "role", "service", "owner", "summary"):
                assert item[field] == getattr(expected, field)
        changes = [r.summary for r in rows if r.kind == "change"]
        if changes:
            result = reader.run_sql(
                ValidatedSQL("SELECT summary FROM context WHERE kind='change'"),
                Scope(datasets=(name,), classes=("*",), sql=True, max_rows=len(changes)),
            )
            assert sorted(r["summary"] for r in result.rows) == sorted(changes)
            for _, flags in zip(result.rows, result.flagged, strict=True):
                assert "summary" in flags
        for row in rows:
            key = row.name or row.host or row.service
            result = reader.run(TypedQuery("lookup_context", kind=row.kind, key=key), scope)
            if row.kind == "change":
                expected = [r for r in rows if r.kind == "change" and r.service == key]
                assert result.total_matched == len(expected)
                assert {r["summary"] for r in result.rows} == {r.summary for r in expected}
            else:
                assert result.total_matched == 1
                assert result.rows[0]["owner"] == row.owner
                assert result.rows[0]["summary"] == row.summary
                if row.kind == "service":
                    assert set(result.rows[0]["depended_on_by"]) == {
                        r.name for r in rows if key in (r.depends_on or [])
                    }
                else:
                    assert result.rows[0]["ip"] == row.ip
                    assert result.rows[0]["role"] == row.role
            for item, flags in zip(result.rows, result.flagged, strict=True):
                for field in ("owner", "summary"):
                    if item[field] is not None:
                        assert field in flags
    listing = ["datasets", "list", "--config", str(config)]
    assert main(listing) == 0
    output = capsys.readouterr().out
    assert f"botsv1  default  Fixture  1999  {len(BODY)}  yes  no" in output
    event = StoredEvent({"class_uid": 4001, "activity_id": 1}, datetime.now(UTC), (), uuid4())
    backend.publish(backend.stage("botsv1", [event]).staged)
    assert main(listing) == 0
    output = capsys.readouterr().out
    assert f"botsv1  default  Fixture  1999  {len(BODY)}  yes  yes" in output
    assert "yes  no" in next(line for line in output.splitlines() if "windows-security" in line)


@pytest.mark.parametrize("fault", ["last", "half", "cache"])
def test_reject_and_retry(public, tmp_path, capsys, fault):
    bodies, requests = public
    target = tmp_path / "hournull-cache/botsv1/botsv1"
    bad = BODY[:-1] + b"?"
    if fault == "cache":
        target.parent.mkdir(parents=True)
        target.write_bytes(bad)
    else:
        bodies["botsv1"] = bad if fault == "last" else BODY[: len(BODY) // 2]
    cmd = ["datasets", "fetch"]
    assert main(cmd) == 1
    assert "botsv1/botsv1" in capsys.readouterr().err
    assert not list(target.parent.iterdir())
    if fault == "cache":
        assert not requests
    bodies["botsv1"] = BODY
    assert main(cmd) == 0
    assert target.read_bytes() == BODY


def test_errors_together(public, tmp_path, capsys):
    for path in (tmp_path / "datasets").glob("*.yaml"):
        data = yaml.safe_load(path.read_bytes())
        data["files"][0].update(url="file:///bad", sha256="wrong", bytes=True)
        data["collected"] = "unknown"
        data["profiles"]["extra"] = ["other"]
        path.write_text("license: duplicate\n" + yaml.safe_dump(data))
    assert main(["datasets", "fetch"]) == 1
    errors = capsys.readouterr().err.splitlines()
    assert any("license" in line and "repeats" in line for line in errors)
    for name in ("botsv1.yaml", "invictus-aws.yaml"):
        for field in (
            "collected",
            "profiles.extra",
            "files[1].url",
            "files[1].bytes",
            "files[1].sha256",
        ):
            assert any(name in line and field in line for line in errors)
    assert not public[1]


def test_list_by_size(public, tmp_path, monkeypatch, capsys):
    target = tmp_path / "hournull-cache/botsv1/botsv1"
    target.parent.mkdir(parents=True)
    target.write_bytes(BODY[:-1] + b"?")
    with monkeypatch.context() as patch:

        def forbid(*args):
            pytest.fail("Listing a dataset read its contents.")

        patch.setattr(hashlib, "file_digest", forbid)
        assert main(["datasets", "list"]) == 0
        assert f"botsv1  default  Fixture  1999  {len(BODY)}  yes  no" in capsys.readouterr().out
    assert main(["datasets", "fetch"]) == 1
    assert not target.exists()
    target.write_bytes(BODY[:-1])
    assert main(["datasets", "list"]) == 0
    assert f"botsv1  default  Fixture  1999  {len(BODY)}  no  no" in capsys.readouterr().out


@pytest.mark.parametrize("point", ["replace", "open", "unlink"])
def test_busy_cache(public, tmp_path, monkeypatch, point):
    target = tmp_path / "hournull-cache/botsv1/botsv1"
    command = ["datasets", "fetch"]
    if point != "replace":
        assert main(command) == 0
    if point == "unlink":
        target.write_bytes(BODY[:-1] + b"?")
    original = getattr(type(target), point)
    attempts = 0

    def busy(path, *args, **kwargs):
        nonlocal attempts
        if (args[0] if point == "replace" else path) == target:
            attempts += 1
            if attempts == 1:
                raise PermissionError("Another process is reading the cache.")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(type(target), point, busy)
    assert main(command) == int(point == "unlink")
    assert attempts == 2
    if point == "unlink":
        assert not target.exists()
    else:
        assert target.read_bytes() == BODY


def test_repeated_yaml_manifest(public, tmp_path, capsys):
    path = tmp_path / "datasets/botsv1.yaml"
    data = yaml.safe_load(path.read_bytes())
    del data["license"]
    body = "<<: {license: inherited}\nlicense: local\n" + yaml.safe_dump(data)
    path.write_text(body)
    assert main(["datasets", "list"]) == 0
    assert "botsv1  default  local" in capsys.readouterr().out
    path.write_text("license: first\n" + body)
    assert main(["datasets", "list"]) == 1
    message = capsys.readouterr().err
    assert (
        path.name in message
        and "The key 'license' on line 3 repeats the one on line 1. Combine them into one."
        in message
    )
