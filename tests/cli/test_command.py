# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import os
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

CONSOLE = Path(sysconfig.get_path("scripts")) / ("hournull.exe" if os.name == "nt" else "hournull")
MODULE = (sys.executable, "-m", "hournull")


def invoke(folder, *args, command=(CONSOLE,)):
    return subprocess.run(  # noqa: S603
        [*command, *args], cwd=folder, capture_output=True, text=True, timeout=15, check=False
    )


@pytest.fixture
def command(tmp_path, monkeypatch):
    # Extend discovery only in the test process that runs the installed command.
    (tmp_path / "sitecustomize.py").write_text(
        "import hournull.cli, pathlib\n"
        "hournull.cli.__path__.append(str(pathlib.Path(__file__).parent / 'commands'))\n"
    )
    folder = tmp_path / "commands"
    folder.mkdir()
    (folder / "inspect_path.py").write_text("""
from hournull.cli import CommandError

def configure(parser):
    parser.add_argument('--fail', action='store_true')
    parser.add_argument('--report', action='store_true')
    parser.add_argument('--expiry', action='store_true')

def run(args,config):
    if args.report:
        raise CommandError('The input file is missing.')
    if args.expiry:
        for agent in config.agents:
            print(agent.expires)
        return 0
    if args.fail:
        raise RuntimeError('private')
    print(config.store.path)
    return 0
""")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    return "inspect-path"


def test_bad_setting(tmp_path, command):
    file = tmp_path / "wrong.toml"
    file.write_text(
        '[[agents]]\nid="bot"\nscope="reader"\ntoken_sha256="hidden"\n[scopes.reader]\nwrong=true'
    )
    result = invoke(tmp_path, command, "--config", file)
    assert result.returncode == 2
    assert "scopes.reader.wrong" in result.stderr
    assert "hidden" not in result.stderr and not result.stdout


def test_other_folder(tmp_path, command):
    folder = tmp_path / "settings"
    folder.mkdir()
    file = folder / "config.toml"
    file.write_text('[store]\npath="logs"')
    result = invoke(tmp_path, command, "--config", file)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(folder / "logs")
    result = invoke(tmp_path, "--config", file, command, command=MODULE)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(folder / "logs")


def test_exit_codes(tmp_path, command):
    assert invoke(tmp_path, command, "--unknown").returncode == 2
    result = invoke(tmp_path, command, "--fail")
    assert result.returncode == 1
    assert result.stderr == (
        "The command failed with an unexpected error (RuntimeError). "
        "Check the settings and the files you named, then try again.\n"
    )


@pytest.mark.parametrize("value", ["{", "[]"])
def test_model_params_requires_a_json_object(tmp_path, value):
    result = invoke(
        tmp_path,
        "bench",
        "--adapter",
        "sample",
        "--provider",
        "sample",
        "--model",
        "sample",
        "--model-params",
        value,
    )
    assert result.returncode == 2
    assert "--model-params" in result.stderr and "JSON object" in result.stderr


def test_command_error(tmp_path, command):
    result = invoke(tmp_path, command, "--report")
    assert result.returncode == 1
    assert result.stderr == "The input file is missing.\n"
    assert not result.stdout


def test_invalid_values(tmp_path, command):
    (tmp_path / "hournull.toml").write_text("""
[store]
retention_days = -1
[sources.logs]
url = "https://localhost"
index = "*"
dataset = "logs"
catch_up_hours = 0
[[agents]]
id = "bot"
scope = "reader"
expires = "tomorrow"
token_sha256 = "hidden"
[[agents]]
id = "other"
scope = "reader"
expires = "2024-02-30T12:00:00Z"
[[agents]]
id = "date"
scope = "reader"
expires = "2024-02-29"
[[agents]]
id = "separator"
scope = "reader"
expires = "2024-02-29X12:00:00"
[scopes.reader]
max_rows = -1
max_seconds = 0
shorten_chars = 0
max_memory = "lots"
max_spill = "0B"
[scopes.other]
max_memory = "-1GB"
max_spill = "0.0001KB"
""")
    result = invoke(tmp_path, command)
    assert result.returncode == 2
    assert not result.stdout
    assert "hidden" not in result.stderr and "lots" not in result.stderr
    assert {line.split()[0] for line in result.stderr.splitlines()} == {
        "store.retention_days",
        "sources.logs.catch_up_hours",
        "agents[0].expires",
        "agents[1].expires",
        "agents[2].expires",
        "agents[3].expires",
        "scopes.reader.max_rows",
        "scopes.reader.max_seconds",
        "scopes.reader.shorten_chars",
        "scopes.reader.max_memory",
        "scopes.reader.max_spill",
        "scopes.other.max_memory",
        "scopes.other.max_spill",
    }


def test_expiry_and_sizes(tmp_path, command):
    (tmp_path / "hournull.toml").write_text("""
[store]
retention_days = 0
[[agents]]
id = "first"
scope = "team"
expires = "2024-02-29T12:00:00"
[[agents]]
id = "second"
scope = "team"
expires = "2024-02-29T12:00:00-05:00"
[scopes.team]
max_memory = "1.5 GiB"
max_spill = "1B"
max_seconds = 1
max_rows = 1
shorten_chars = 1
""")
    result = invoke(tmp_path, command, "--expiry")
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["2024-02-29T12:00:00+00:00", "2024-02-29T12:00:00-05:00"]


def test_utf8_bom(tmp_path, command):
    file = tmp_path / "settings.toml"
    file.write_text('[store]\npath="events"', encoding="utf-8-sig")
    result = invoke(tmp_path, command, "--config", file)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == str(tmp_path / "events")


@pytest.mark.parametrize(
    ("broken", "location"),
    [
        ("token_sha256 = hidden", "line 2, column 16"),
        ('token_sha256 = ["hidden"', "line 2, column 25"),
    ],
)
def test_syntax_location(tmp_path, command, broken, location):
    (tmp_path / "hournull.toml").write_text("[[agents]]\n" + broken)
    result = invoke(tmp_path, command)
    assert result.returncode == 2
    assert location in result.stderr
    assert "hidden" not in result.stderr and not result.stdout


def test_help(tmp_path):
    for entry in ((CONSOLE,), MODULE):
        result = invoke(tmp_path, "--help", command=entry)
        assert result.returncode == 0
        assert "--config" in result.stdout
