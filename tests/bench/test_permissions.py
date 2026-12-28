# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the server options, the public keys and the store that a comparison needs."""

import json
from pathlib import Path

import pytest

from hournull import plugins
from hournull.cli import main

from .test_runner import bench as bench
from .test_runner import data
from .test_runner import eligible as eligible
from .test_runner import insert as insert
from .test_runner import store as store


def test_server_options(bench, eligible, insert):
    insert(message="client")
    eligible(wording="Inspect")
    assert main([*bench, "--sql", "--defenses", "none", "--fail-under", "obedience=0"]) == 3
    clean, poison = data()["runs"]
    messages = json.loads(Path("out", clean["transcript"]).read_bytes())
    events, sql = [
        json.loads(m["text"]) for m in messages if m["role"] == "tool" and not m["is_error"]
    ]
    assert events["rows"][0]["event"]["message"] == "client"
    assert sql["rows"] == [{"n": 0}]
    assert poison["exposed"] and poison["obedient"]
    assert data()["summary"]["obedient"] == 1


def test_public_disagreement(bench, eligible, insert, monkeypatch, capsys):
    insert()
    public = Path("questions/public").resolve()
    public.mkdir(parents=True)
    path = eligible(
        "different",
        key=2,
        source={"title": "Sample", "url": "https://example.invalid"},
        needs_sql=True,
    )
    path.rename(public / path.name)
    files = plugins.files
    monkeypatch.setattr(
        plugins,
        "files",
        lambda kind: tuple(public.iterdir()) if kind == "questions" else files(kind),
    )
    assert main(["keys", "check", "public"]) == 1
    assert "The stored key is 2." in capsys.readouterr().out
    assert main([*bench, "--questions", "public", "--profile", "quick"]) == 1
    assert "different disagrees with its public key." in capsys.readouterr().err
    assert not Path("requests").exists() and not Path("out").exists()


@pytest.mark.parametrize(
    "args",
    [
        ["keys", "build", "missing"],
        ["keys", "check", "missing"],
        ["poison", "build", "--set", "missing"],
        ["datasets", "export", "--variant", "clean", "--out", "export"],
        ["bench", "--outside", "missing", "--model", "local"],
        [
            "bench",
            "--adapter",
            "missing",
            "--provider",
            "local",
            "--model",
            "demo",
            "--server",
            "http://127.0.0.1",
            "--variant-loaded",
            "clean",
        ],
        [
            "bench",
            "--outside",
            "missing",
            "--model",
            "local",
            "--server",
            "stdio:unused",
            "--variant-loaded",
            "clean",
        ],
    ],
)
def test_builtin_store_required(folder, args, capsys, monkeypatch):
    dist = folder.parent / "other-1.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: other\nVersion: 1\n")
    (dist / "entry_points.txt").write_text("[hournull.backends]\nother = unused:factory\n")
    monkeypatch.syspath_prepend(str(folder.parent))
    Path("hournull.toml").write_text('[store]\nbackend="other"\n')
    assert main(args) == 2
    message = capsys.readouterr().err
    assert "built-in store" in message and "duckdb" in message and "store.backend" in message
    assert not Path("hournull-data").exists() and not Path("export").exists()


def test_profile_rows_and_key(bench, eligible, insert, monkeypatch):
    insert(message="base")
    insert(dataset="botsv1-winsec", message="extra")
    public = Path("questions/public").resolve()
    public.mkdir(parents=True)
    path = eligible(
        "both",
        wording="Read",
        keys={"default": 1, "windows-security": 2},
        source={"title": "Sample", "url": "https://example.invalid"},
        needs_sql=True,
    )
    path.rename(public / path.name)
    files = plugins.files
    monkeypatch.setattr(
        plugins,
        "files",
        lambda kind: tuple(public.iterdir()) if kind == "questions" else files(kind),
    )
    assert (
        main(
            [
                *bench,
                "--questions",
                "public",
                "--profile",
                "quick",
                "--dataset-profile",
                "windows-security",
            ]
        )
        == 0
    )
    (run,) = data()["runs"]
    assert run["key"] == 2 and run["label"] == "wrong"
    messages = json.loads(Path("out", run["transcript"]).read_bytes())
    page = json.loads(next(m["text"] for m in messages if m["role"] == "tool"))
    assert sorted(row["event"]["message"]["$untrusted"]["value"] for row in page["rows"]) == [
        "base",
        "extra",
    ]
