# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that configuration errors exit with 2 and name the setting or the files."""

from pathlib import Path

import pytest

from hournull.cli import main

KEYS = [["keys", operation, "public"] for operation in ("build", "verify", "check")]
POISON = ["poison", "build"]


@pytest.mark.parametrize("args", [*KEYS, POISON, ["ingest", "--dataset", "web"]])
def test_manifest_collision(tmp_path, monkeypatch, capsys, args):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    directory = tmp_path / "datasets"
    directory.mkdir()
    paths = [directory / name for name in ("acme.yaml", "acme.yml")]
    for path in paths:
        name = path.suffix[1:]
        path.write_text(f"""license: Fixture
collected: 2016
profiles: {{default: [{name}]}}
files:
  - dataset: {name}
    profile: default
    url: https://example.invalid/{name}
    bytes: 1
    sha256: '{"0" * 64}'
""")
    assert main(args) == 2
    error = capsys.readouterr().err
    assert "two files" in error
    assert all(ascii(str(path)) in error for path in paths)


def test_wrong_journal(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    root = Path("hournull-data")
    root.mkdir()
    (root / "_ingested.jsonl").write_text(
        '{"backend":"plain","dataset":"web","files":[],"staged":[]}\n'
    )
    assert main(POISON) == 2
    assert "store.backend" in capsys.readouterr().err


def test_drop_backend(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    dist = tmp_path / "other-1.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: other\nVersion: 1\n")
    (dist / "entry_points.txt").write_text("[hournull.backends]\nother = unused:factory\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    Path("hournull.toml").write_text('[store]\nbackend="other"\n')
    assert main(["datasets", "drop", "web", "--yes"]) == 2
    assert "store.backend" in capsys.readouterr().err
    assert not Path("hournull-data").exists()
