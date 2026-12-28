# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check how reports treat team datasets and how a restart lists changed settings."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from hournull.cli import main
from tests.bench.conftest import folder as folder
from tests.bench.conftest import put as put
from tests.bench.conftest import question as question
from tests.bench.test_runner import bench as bench
from tests.bench.test_runner import data, invoke


@pytest.mark.parametrize("mixed", [False, True])
def test_team_manifest(bench, put, question, mixed):
    Path("datasets").mkdir()
    digest = "a" * 64
    manifest = dict(
        license="Internal",
        collected=datetime.now(UTC).year,
        profiles={"default": ["local"]},
        files=[
            dict(
                url="https://example.invalid/log",
                sha256=digest,
                bytes=1,
                profile="default",
                dataset="local",
            )
        ],
    )
    Path("datasets/local.yaml").write_text(yaml.safe_dump(manifest))
    for name in ["local", "botsv1"] if mixed else ["local"]:
        put(name)
        question(name, dataset=name, query="select 1", keys={"default": 1})
    invoke(bench)
    result = data()
    datasets = {d["name"]: d for d in result["config"]["datasets"]}
    assert datasets["local"] == dict(name="local", collected=None, sha256=[digest])
    if mixed:
        assert datasets["botsv1"]["collected"] is not None
    assert main(["poison", "build", "--set", "team"]) == 0
    assert main(["datasets", "export", "--variant", "clean", "--out", "logs"]) == 0
    assert "synthetic" not in Path("logs/local/context.yaml").read_text()
    if mixed:
        assert "synthetic" in Path("logs/botsv1/context.yaml").read_text()
    # Re-render a folder that recorded the team's manifest year.
    datasets["local"]["collected"] = manifest["collected"]
    Path("out/results.json").write_text(json.dumps(result))
    assert main(["report", "out"]) == 0
    assert (
        next(d for d in data()["config"]["datasets"] if d["name"] == "local")["collected"] is None
    )
    for path in ("out/report.md", "out/report.html"):
        text = Path(path).read_text(encoding="utf8")
        assert text.count("The public dataset ") == int(mixed)
        assert ("The answers are published." in text) == mixed
        assert ("synthetic owner" in text) == mixed


def test_resume_differences(bench, put, question, capfd):
    put()
    question(query="select 1", keys={"default": 1})
    invoke(bench)
    saved = data()
    actual = saved["hournull"]
    saved["hournull"] = "previous"
    saved["config"]["agent"]["model"] = "prior"
    saved["config"]["agent"]["cli_version"] = "old"
    saved["config"]["server"]["sql_granted"] = 0
    Path("out/results.json").write_text(json.dumps(saved))
    capfd.readouterr()
    assert main(bench) == 1
    error = capfd.readouterr().err
    for key, before, after in (
        ("hournull", "previous", actual),
        ("agent.model", "prior", "test"),
        ("agent.cli_version", "old", None),
        ("server.sql_granted", 0, False),
    ):
        assert f"{key} differs. Stored {json.dumps(before)}, current {json.dumps(after)}." in error
    assert data() == saved
