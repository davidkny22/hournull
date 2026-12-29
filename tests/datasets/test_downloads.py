# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check cache isolation, reuse and profiles with a loopback manifest."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from hournull.cli import main
from hournull.intake.datasets import download

from .test_commands import BODY
from .test_commands import public as public

CMD = ["datasets", "fetch"]


def test_restart(public, tmp_path):
    hook = tmp_path / "hook"
    hook.mkdir()
    (hook / "sitecustomize.py").write_text("""
import os
from pathlib import Path
replace=Path.replace
def stop(path,target):
    if target.name=="botsv1":
        os._exit(77)
    return replace(path,target)
Path.replace=stop
""")
    cache = tmp_path / "hournull-cache"
    for _ in range(2):
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-m", "hournull", *CMD],
            env=dict(os.environ, PYTHONPATH=str(hook)),
            timeout=30,
        )
        assert proc.returncode == 77
        assert not list((cache / "botsv1").iterdir())
        (partial,) = [p for p in cache.iterdir() if p.is_file()]
        assert partial.read_bytes() == BODY
        partial.write_bytes(BODY + b"stale")
    assert main(CMD) == 0
    assert not partial.exists()
    assert (cache / "botsv1/botsv1").read_bytes() == BODY


def test_profile_and_hash(public, capsys):
    _, requests = public
    assert main(CMD) == 0
    requests.clear()
    path = Path("datasets/botsv1.yaml")
    manifest = yaml.safe_load(path.read_bytes())
    manifest["profiles"]["team"] = manifest["profiles"]["default"]
    manifest["files"][0]["bytes"] += 1
    path.write_text(yaml.safe_dump(manifest))
    assert main([*CMD, "--profile", "team"]) == 0
    assert not requests
    assert main([*CMD, "--profile", "unknown"]) == 2
    error = capsys.readouterr().err
    assert all(name in error for name in ("team", "default", "windows-security", "unknown"))


@pytest.mark.parametrize("name", ["hz-canary", "Web", "bad-context"])
def test_bad_manifest(public, name):
    path = Path("datasets/botsv1.yaml")
    path.write_text(path.read_text().replace("botsv1", name))
    assert main(CMD) == 2
    assert not public[1]


@pytest.mark.parametrize(
    "name,refused",
    [("nul", True), ("COM1.json.gz", True), ("console.json", False), ("com10", False)],
)
def test_device_name(public, capsys, name, refused):
    path = Path("datasets/botsv1.yaml")
    manifest = yaml.safe_load(path.read_bytes())
    source = manifest["files"][0]
    source["url"] = source["url"].rsplit("/", 1)[0] + "/" + name
    path.write_text(yaml.safe_dump(manifest))
    assert bool(main(["datasets", "list"])) == refused
    assert ("needs an HTTP or HTTPS address with a file name" in capsys.readouterr().err) == refused


@pytest.mark.parametrize(
    "name,expected",
    [
        ("invictus-aws", ["/invictus-aws"]),
        ("botsv1", ["/botsv1", "/logs/botsv1", "/botsv1-winsec"]),
    ],
)
def test_named_fetch(public, name, expected):
    assert main([*CMD, name, "--profile", "windows-security"]) == 0
    assert public[1] == expected


def test_unanswered_check(public, unanswered, monkeypatch, capsys):
    assert main(CMD) == 0
    with unanswered("botsv1"):
        assert main(["datasets", "list"]) == 1
    assert "hournull-cache" in capsys.readouterr().err
    with unanswered("dataset=botsv1-context", listing=True):
        assert main(["datasets", "list"]) == 1
    assert "dataset=botsv1-context" in capsys.readouterr().err
    verified = download._verified

    def silent(source, cache):
        with unanswered(source.filename):
            return verified(source, cache)

    with monkeypatch.context() as patch:
        patch.setattr(download, "_verified", silent)
        assert main(CMD) == 1
    assert Path("hournull-cache/botsv1/botsv1").read_bytes() == BODY


def test_unknown_name(public, capsys):
    assert main([*CMD, "botsv1-winsec"]) == 2
    assert "botsv1-winsec" in capsys.readouterr().err
    assert not public[1]


@pytest.mark.parametrize("other", ["botsv1.yml", "nested/botsv1.yaml"])
def test_manifest_name_collision(public, capsys, other):
    path = Path("datasets/botsv1.yaml")
    duplicate = path.parent / other
    duplicate.parent.mkdir(exist_ok=True)
    duplicate.write_text(path.read_text().replace("botsv1", "second"))
    assert main(["datasets", "list"]) == 2
    error = capsys.readouterr().err
    assert all(ascii(str(p.resolve())) in error for p in (path, duplicate))
