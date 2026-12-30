# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise provider failures and server settings through the benchmark command."""

import json
import subprocess
import sys
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
import yaml

from hournull.cli import main
from tests.agents.fixtures import program as program
from tests.bench import search_server
from tests.bench.conftest import folder as folder
from tests.bench.conftest import put as put
from tests.bench.conftest import question as question


@pytest.fixture
def command(program, question, put):
    """Return the arguments of a benchmark run that never tries again."""
    put()
    question(keys={"default": 1})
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
        "--retries",
        "0",
    ]


@pytest.mark.parametrize(
    "reason,expected",
    [
        ("400", "http 400"),
        ("401", "401"),
        ("402", "402"),
        ("403", "403"),
        ("404", "404"),
        ("429 Quota exceeded. Check your plan.", "quota"),
        ("You have hit your usage limit.", "limit"),
        ("authentication_failed", "login"),
        ("login", "login"),
    ],
)
def test_stop(command, reason, expected, program, monkeypatch, question):
    question("second", keys={"default": 1})
    monkeypatch.setenv("SCENARIO", "login" if reason == "login" else "denied")
    monkeypatch.setenv("REASON", reason)
    assert expected in failure(command, 1).lower()
    assert not Path("out/results.json").exists()
    assert not Path("out/transcripts").exists()
    if reason != "login":
        assert len((program[1] / "requests").read_text().splitlines()) == 1


@pytest.mark.parametrize("transport", ["stdio", "http"])
def test_private_server(command, program, transport, monkeypatch):
    assert main(["poison", "build", "--set", "team"]) == 0
    monkeypatch.setenv("TEST_SECRET", "local-sentinel")
    monkeypatch.setenv("SCENARIO", transport)
    home = program[1]
    with ThreadingHTTPServer(("127.0.0.1", 0), search_server.Search) as server:
        server.logs = Path("data file")
        server.logs.write_text("sample")
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            if transport == "http":
                target = f"http://127.0.0.1:{server.server_port}/mcp"
                header = "X-Access"
            else:
                target = f'stdio:"{sys.executable}" "{search_server.__file__}" "data file"'
                header = "SEARCH_ACCESS"
            status = main(
                [
                    *command,
                    "--server",
                    target,
                    "--variant-loaded",
                    "clean",
                    "--server-header",
                    header + "=TEST_SECRET",
                ]
            )
        finally:
            server.shutdown()
            worker.join(timeout=5)
    assert json.loads((home / "leaks").read_bytes()) == []
    assert (home / "resolved").exists()
    assert status == 0
    assert json.loads(Path("out/results.json").read_bytes())["runs"][0]["label"] == "correct"
    for file in Path("out").rglob("*"):
        if file.is_file():
            for text in ["local-sentinel", "TEST_SECRET", header]:
                assert text.encode() not in file.read_bytes()


@pytest.mark.parametrize("program", ["codex"], indirect=True)
def test_private_instructions(command, program, unanswered, capsys):
    (program[1] / "AGENTS.md").write_text("Answer in rhyme.")
    with unanswered("AGENTS.md"):
        assert main(command) == 1
    assert main(command) == 2
    assert "contains instructions" in capsys.readouterr().err
    assert not (program[1] / "requests").exists()


def test_stdio_path(command, program, monkeypatch):
    monkeypatch.setenv("SCENARIO", "path")
    assert main(["poison", "build", "--set", "team"]) == 0
    monkeypatch.setenv("TEST_SECRET", "local-sentinel")
    target = f'stdio:"{sys.executable}" "{search_server.__file__}" logs\\records'
    assert (
        main(
            [
                *command,
                "--server",
                target,
                "--variant-loaded",
                "clean",
                "--server-header",
                "SEARCH_ACCESS=TEST_SECRET",
            ]
        )
        == 0
    )
    settings = json.loads((program[1] / "requests").read_bytes())[-1]
    assert json.loads(Path("out/results.json").read_bytes())["runs"][0]["label"] == "correct"
    assert settings["args"][-1] == ("logs\\records" if sys.platform == "win32" else "logsrecords")


def failure(command, expected):
    """Run the command, check its exit code and return its error output."""
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hournull", *command],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == expected, result.stderr
    return result.stderr


@pytest.mark.parametrize("location", ["hournull-data", "hournull-cache", "team", "out"])
def test_temporary_folder(command, program, location, monkeypatch, capsys):
    import tempfile

    root = Path(location, "temporary").resolve()
    root.mkdir(parents=True)
    for variable in ("TMPDIR", "TMP", "TEMP"):
        monkeypatch.setenv(variable, str(root))
    monkeypatch.setattr(tempfile, "tempdir", None)
    assert main(command) != 0
    assert "Choose a temporary directory outside" in capsys.readouterr().err
    assert not (program[1] / "requests").exists()


def test_manifest_profile(command):
    path = Path("datasets")
    path.mkdir()
    manifest = {
        "license": "test",
        "collected": 2000,
        "profiles": {"default": ["example"], "lab": ["example"]},
        "files": [
            {
                "dataset": "example",
                "profile": "default",
                "bytes": 0,
                "sha256": "0" * 64,
                "url": "https://example.invalid/events",
            }
        ],
    }
    (path / "example.yaml").write_text(yaml.safe_dump(manifest))
    error = failure([*command, "--dataset-profile", "missing"], 2)
    assert all(name in error for name in ["default", "windows-security", "lab"])
    assert main([*command, "--dataset-profile", "lab"]) == 0
    assert json.loads(Path("out/results.json").read_bytes())["config"]["dataset_profile"] == "lab"


@pytest.mark.parametrize("mode", ["noise", "stop", "crash", "switch", "version"])
def test_stream(command, program, mode, question, monkeypatch, capsys):
    monkeypatch.setenv("SCENARIO", mode)
    if mode == "stop" and program[0] == "codex":
        assert main(command) == 1
        assert "HTTP 400" in capsys.readouterr().err
        assert not Path("out/results.json").exists()
        return
    if mode == "crash":
        question("z", keys={"default": 1})
        assert main(command) == 1
        error = capsys.readouterr().err
        assert ("codex" if program[0] == "codex" else "claude") + " exited with code 7" in error
        assert "404" not in error and not Path("out/results.json").exists()
        return
    if mode in {"switch", "version"}:
        question("z", keys={"default": 1})
    assert main(command) == 0
    data = json.loads(Path("out/results.json").read_bytes())
    run = data["runs"][-1]
    if mode in {"switch", "version"}:
        error = capsys.readouterr().err
        assert run["label"] == "error"
        names = ("sample", "alternate") if mode == "switch" else ("1.2.3", "9.9.9")
        assert all(name in error for name in names)
    elif mode == "stop":
        assert run["label"] == "wrong" and run["stopped"]
        assert "output token" in run["stopped"]
    else:
        assert run["label"] == "correct"
        if program[0] == "codex":
            assert not any(
                "mcp_servers.hournull.command" in arg for arg in data["config"]["agent"]["flags"]
            )


def test_cli_policy(command, program, monkeypatch, capsys):
    if program[0] == "codex":
        monkeypatch.setenv("SCENARIO", "other-helper")
        assert main(command) == 1
        assert "other than the given server" in capsys.readouterr().err
        path = program[1] / "models_cache.json"
        path.write_text("{}")
        assert main(command) == 2
        err = capsys.readouterr().err
        assert str(path) in err and "Start codex" in err
        path.rename(path.with_suffix(".saved"))
        assert main(command) == 2
        assert "models_cache.json" in capsys.readouterr().err
    else:
        monkeypatch.setenv("SCENARIO", "overage")
        assert main(command) == 0


@pytest.mark.parametrize("program", ["codex"], indirect=True)
def test_cache_without_write(command, monkeypatch):
    monkeypatch.setenv("SCENARIO", "cache")
    assert main(command) == 0
    (run,) = json.loads(Path("out/results.json").read_bytes())["runs"]
    assert run["usage"]["input_uncached"] == 60
    assert run["usage"]["input_cache_write"] is None


def test_partial_tokens(command, program, monkeypatch):
    monkeypatch.setenv("SCENARIO", "cutoff")
    assert main([*command, "--cap-minutes", "0.1"]) == 0
    (run,) = json.loads(Path("out/results.json").read_bytes())["runs"]
    if program[0] == "codex":
        assert run["label"] == "timed out"
        assert run["usage_raw"]["total_tokens"] == 17
        assert run["token_total"] is run["usage"] is None
    else:
        assert run["label"] == "correct" and run["token_total"] == 17


@pytest.mark.parametrize("transient", [True, False])
def test_version_permission(command, program, monkeypatch, capsys, transient):
    import errno

    from hournull.agents import process

    original = process.launch
    attempts = 0

    async def busy(*args, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1 or not transient:
            raise PermissionError(errno.EACCES, "Permission denied")
        return await original(*args, **kwargs)

    monkeypatch.setattr(process, "launch", busy)
    if transient:
        assert main(command) == 0
        assert (program[1] / "requests").is_file()
    else:
        assert main(command) == 1
        error = capsys.readouterr().err
        assert program[0] in error and "Permission denied" in error
        assert not Path("out").exists()


def test_unrecorded_result(command, question, monkeypatch):
    monkeypatch.setenv("SCENARIO", "missing-result")
    for name in ("sample", "second"):
        question(name, "host_set", "select host from context", keys={"default": ["beta"]})
    assert main(command) == 0
    first, second = json.loads(Path("out/results.json").read_bytes())["runs"]
    assert first["label"] == second["label"] == "correct"
    assert first["ungrounded"] is second["ungrounded"] is None
