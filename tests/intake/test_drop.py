# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise the drop command through command discovery."""

import json
from datetime import UTC, datetime
from importlib import import_module
from pathlib import Path

import pytest

from hournull import cli
from hournull.intake.journal import source_lock

ROOT = Path("hournull-data")
CMD = ["datasets", "drop", "web"]
INGEST = ["ingest", "--dataset", "web", "logs"]
JOURNAL = ROOT / "_ingested.jsonl"


def test_missing(logs, capsys):
    assert cli.main(["datasets", "drop", "nothere", "--yes"]) == 1
    output = capsys.readouterr()
    assert "no dataset 'nothere'" in output.err and "removed" not in output.out


def test_source_files_only(logs, capsys):
    Path("hournull.toml").write_text(
        '[sources.local]\nurl="https://localhost"\nindex="logs"\ndataset="web"'
    )
    source = ROOT / "_sources" / "local" / "pending.tmp"
    source.parent.mkdir(parents=True)
    source.touch()
    assert cli.main([*CMD, "--yes"]) == 0
    assert not source.exists()
    assert cli.main([*CMD, "--yes"]) == 1
    assert "no dataset 'web'" in capsys.readouterr().err


@pytest.fixture
def dataset(logs):
    Path("hournull.toml").write_text(
        '[sources.local]\nurl="https://localhost"\nindex="logs"\ndataset="web"'
    )
    context = Path("context.yaml")
    context.write_text("services: []\nchanges: []\nassets: []")
    data = f'{{"at":"{datetime.now(UTC).isoformat()}","msg":"host"}}\n'.encode()
    (logs / "input").write_bytes(data)
    assert cli.main([*INGEST, "--context", str(context)]) == 0
    assert cli.main(["ingest", "--dataset", "other", "logs"]) == 0
    source = ROOT / "_sources" / "local" / "ids"
    source.parent.mkdir(parents=True)
    source.write_text("record")
    return data


@pytest.mark.parametrize("point", ["files", "sources", "journal"])
def test_restart(dataset, point, monkeypatch, capsys):
    original = JOURNAL.read_bytes()
    other = list((ROOT / "dataset=other").rglob("*.parquet"))

    def fail(*args):
        raise InterruptedError

    with monkeypatch.context() as patch:
        patch.setattr(
            import_module("hournull.cli._datasets_drop"),
            {"files": "remove", "sources": "remove_sources", "journal": "rewrite"}[point],
            fail,
        )
        assert cli.main([*CMD, "--yes"]) == 1
    assert JOURNAL.read_bytes() == original
    assert bool(list((ROOT / "dataset=web").rglob("*.parquet"))) == (point == "files")
    assert (ROOT / "_sources/local/ids").exists() == (point != "journal")
    assert cli.main([*CMD, "--yes"]) == 0
    assert list(ROOT.rglob("*.parquet")) == other
    assert not (ROOT / "_sources/local/ids").exists()
    assert json.loads(JOURNAL.read_bytes())["dataset"] == "other"
    assert Path("logs/input").read_bytes() == dataset
    capsys.readouterr()
    assert cli.main(INGEST) == 0
    assert "written 1" in capsys.readouterr().out
    assert len(list((ROOT / "dataset=web").rglob("*.parquet"))) == 1


def test_refuse(dataset, monkeypatch, capsys):
    journal = JOURNAL.read_bytes()
    files = set(ROOT.rglob("*.parquet"))
    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert cli.main(CMD) == 0
    with source_lock(ROOT, "local"):
        assert cli.main([*CMD, "--yes"]) == 1
        assert "source 'local'" in capsys.readouterr().err
    assert JOURNAL.read_bytes() == journal
    assert set(ROOT.rglob("*.parquet")) == files
    assert (ROOT / "_sources/local/ids").exists()
    monkeypatch.setattr("builtins.input", lambda prompt: "yes")
    assert cli.main(CMD) == 0
    assert not list((ROOT / "dataset=web").rglob("*.parquet"))


@pytest.mark.parametrize("point", ["open", "replace", "unlink"])
def test_busy_journal_or_source(dataset, monkeypatch, point):
    original = getattr(Path, point)
    attempts = 0

    def busy(path, *args, **kwargs):
        nonlocal attempts
        target = args[0] if point == "replace" else path
        name = "ids" if point == "unlink" else JOURNAL.name
        if target.name == name:
            attempts += 1
            if attempts == 1:
                raise PermissionError("The file is open.")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, point, busy)
    assert cli.main([*CMD, "--yes"]) == 0
    assert attempts == 2
    assert json.loads(JOURNAL.read_bytes())["dataset"] == "other"
    assert not (ROOT / "_sources/local/ids").exists()
