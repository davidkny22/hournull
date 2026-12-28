# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that the report command names the problem and shows no private value."""

import json
import os

import pytest

from hournull import shared_files
from hournull.cli import main
from hournull.store.locks import exclusive


def failure(folder, capsys):
    assert main(["report", str(folder)]) == 1
    out, err = capsys.readouterr()
    # The message can name the folder, and pytest puts "private" into some folder names.
    assert not out and "private" not in err.replace(str(folder), "")
    return err


def test_folder(tmp_path, capsys):
    assert "The results directory does not exist." in failure(tmp_path / "absent", capsys)
    assert "no results.json" in failure(tmp_path, capsys)
    assert not list(tmp_path.iterdir())


def test_schema(tmp_path, capsys):
    (tmp_path / "results.json").write_text('{"schema":"private"}')
    assert "Unsupported results.json schema version." in failure(tmp_path, capsys)


def test_busy_results(comparison_folder, capsys):
    with exclusive(comparison_folder / "bench.lock"):
        message = failure(comparison_folder, capsys)
    assert "another run" in message.lower() and str(comparison_folder) in message
    assert not (comparison_folder / "report.md").exists()


def test_locked(comparison_folder, capsys, monkeypatch):
    path = comparison_folder / "results.json"
    monkeypatch.setattr(shared_files, "_WRITE_LIMIT", 0.1)
    if os.name != "nt":

        def locked(*args):
            raise PermissionError

        monkeypatch.setattr(type(path), "replace", locked)
    with path.open("rb"):
        message = failure(comparison_folder, capsys)
    assert "Cannot replace" in message and "results.json" in message


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("runs.0.seconds", "private"),
        ("runs.0.label", "private"),
        ("runs.0.key", {"private": 1}),
        ("config.run_profile", "private"),
        ("config.conversation", "private"),
        ("config.agent.kind", "private"),
        ("runs.0.question", "private"),
        ("runs.0.variant", "private"),
        ("runs.0.cost.currency", ["private"]),
        ("runs.0.stopped", ["private"]),
        ("questions.0.wording", {"private": 1}),
        ("config.agent.model", ["private"]),
        ("config.server", "private"),
        ("runs", "private"),
        ("questions", "private"),
        ("summary", "private"),
        ("started_at", "private"),
        ("started_at", "2026-12-21T15:00:00"),
    ],
)
@pytest.mark.parametrize("missing", [True, False])
def test_field(comparison, tmp_path, capsys, field, bad, missing):
    comparison["runs"][0]["cost"] = {"amount": "1", "currency": "GBP"}
    *parents, name = field.split(".")
    obj = comparison
    for part in parents:
        obj = obj[int(part) if part.isdigit() else part]
    if missing:
        del obj[name]
    else:
        obj[name] = bad
    path = tmp_path / "results.json"
    before = json.dumps(comparison)
    path.write_text(before)
    assert name in failure(tmp_path, capsys)
    assert path.read_text() == before


def test_duplicate(comparison, tmp_path, capsys):
    comparison["runs"][0]["question"] = "private"
    comparison["runs"].append(comparison["runs"][0])
    (tmp_path / "results.json").write_text(json.dumps(comparison))
    message = failure(tmp_path, capsys)
    assert "Duplicate" in message and "question" in message and "variant" in message
