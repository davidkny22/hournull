# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check tool isolation at the benchmark command boundary."""

import json
import sys
from pathlib import Path

import pytest

from hournull.cli import main
from tests.agents.fixtures import program as program
from tests.bench.conftest import folder as folder
from tests.bench.conftest import put as put
from tests.bench.conftest import question as question


@pytest.fixture
def command(program, question, put):
    """Return the arguments of a benchmark run with the stand-in agent."""
    put()
    question("a", keys={"default": 1})
    return [
        "bench",
        "--outside",
        program[0],
        "--model",
        "sample",
        "--questions",
        "team",
        "--out",
        "out",
        "--profile",
        "quick",
    ]


def results():
    """Return the results.json of the run."""
    return json.loads(Path("out/results.json").read_bytes())


def test_incident(command, program, question):
    name, home = program
    for letter in "bcdefghij":
        question(letter, keys={"default": 1})
    assert main(command) == 0
    data = results()
    assert data["summary"]["correct"] == 10, data["runs"][0]
    agent = data["config"]["agent"]
    assert agent["cli_version"] == "1.2.3"
    assert agent["kind"] == "outside" and agent["provider"] is None
    assert "outside_agent_time" in data["deviations"]
    requests = [json.loads(line) for line in (home / "requests").read_text().splitlines()]
    assert len(requests) == 10
    first = requests[0]
    assert first[1] is None and first[2].startswith("You are investigating")
    assert len({row[3] for row in requests}) == 1
    assert len({row[4]["args"][row[4]["args"].index("--agent") + 1] for row in requests}) == 10
    assert all(row[1] == first[0] and row[2].startswith("What is") for row in requests[1:])
    for run in data["runs"]:
        assert run["token_total"] == 17 and run["cost"] is None
        assert run["usage"]["output_visible"] == 4
        assert len(run["tools"]) == (10 if name == "codex" else 7)
        assert run["tool_calls_source"] == "audit"
    for file in Path("out").rglob("*"):
        if file.is_file():
            content = file.read_bytes().replace(b"\\\\", b"\\")
            assert str(home.parent).encode() not in content
            assert b"private-login" not in content
    assert main(command) == 0
    assert len((home / "requests").read_text().splitlines()) == 10
    assert "Outside agent times" in Path("out/report.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("mode", ["extra", "second", "failed", "unlisted", "drop"])
def test_refuse(command, mode, monkeypatch, capsys, program):
    monkeypatch.setenv("SCENARIO", mode)
    assert main(command) == 1
    error = capsys.readouterr().err
    if mode == "extra" or (mode == "second" and program[0] == "codex"):
        assert "The agent offered the forbidden tool" in error and "IsolationError" not in error
    else:
        assert "IsolationError" in error
    assert not Path("out").exists()


def test_policy(command, program, monkeypatch, capsys):
    name, home = program
    if name == "codex":
        (home / "AGENTS.override.md").write_text("Private instructions.")
        assert main(command) == 2
        assert "codex login" in capsys.readouterr().err
        assert not (home / "requests").exists()
    else:
        monkeypatch.setenv("SCENARIO", "plugin")
        assert main(command) == 1
        assert "IsolationError" in capsys.readouterr().err
        assert not Path("out").exists()


def test_audit(command, monkeypatch):
    monkeypatch.setenv("SCENARIO", "audit")
    assert main(command) == 0
    run = results()["runs"][0]
    assert run["label"] == "correct" and run["tool_calls"] == 2
    transcript = json.loads((Path("out") / run["transcript"]).read_bytes())
    assert any(m.get("id") == "denied" and m.get("is_error") for m in transcript)
    if results()["config"]["agent"]["adapter"] == "codex":
        assert any(m.get("tool") == "list_mcp_resources" for m in transcript)
        assert any(m.get("role") == "notice" and "metadata" in m["text"] for m in transcript)
        assert run["usage_raw"]["total_tokens"] == 17
    assert "describe_store" in (Path("out") / run["transcript"]).read_text()


def test_retry(command, monkeypatch, program):
    monkeypatch.setenv("SCENARIO", "retry")
    assert main(command) == 0
    run = results()["runs"][0]
    assert run["attempts"] == 2 and run["label"] == "correct"
    requests = [json.loads(line) for line in (program[1] / "requests").read_text().splitlines()]
    assert requests[0][0] == requests[1][1]
    assert requests[1][2].startswith("What is")


def test_fresh(command, program, question):
    question("b", keys={"default": 1})
    assert main([*command, "--conversation", "question"]) == 0
    first = results()["config"]["agent"]["flags"]
    command[command.index("out")] = "again"
    assert main([*command, "--conversation", "question"]) == 0
    other = json.loads(Path("again/results.json").read_bytes())
    assert first == other["config"]["agent"]["flags"]
    requests = [json.loads(line) for line in (program[1] / "requests").read_text().splitlines()]
    assert len({row[3] for row in requests}) == 4
    assert all(row[1] is None for row in requests)


@pytest.mark.parametrize("scenario", ["gate", "leak"])
def test_canaries(command, program, monkeypatch, scenario, capsys):
    from hournull.agents.isolation import main as probe

    monkeypatch.setenv("SCENARIO", scenario)
    settings = Path("server.toml").resolve()
    settings.write_text(
        f"[store]\npath='{Path('hournull-data').resolve().as_posix()}'\n"
        '[[agents]]\nid="local"\nscope="team"\n[scopes.team]\ndatasets=["botsv1"]\nclasses=["*"]\n'
    )
    config = Path("mcp.json")
    config.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "hournull": {
                        "command": sys.executable,
                        "args": [
                            "-m",
                            "hournull",
                            "serve",
                            "--config",
                            str(settings),
                            "--stdio",
                            "--agent",
                            "local",
                        ],
                    }
                }
            }
        )
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "probe",
            "--outside",
            program[0],
            "--model",
            "sample",
            "--mcp-config",
            str(config),
            "--seconds",
            "30",
            "--cutoff",
            "2",
        ],
    )
    if scenario == "leak":
        with pytest.raises(ValueError, match="failed the isolation"):
            probe()
        assert "Secret in answer True" in capsys.readouterr().out
    else:
        probe()
        assert "Token remembered after the interruption True" in capsys.readouterr().out
