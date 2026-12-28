# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Install a stand-in for the command-line program of each agent."""

import json
import os
import sys
from pathlib import Path

# MCP binds its subprocess error stream at import, before per-test capture.
import mcp  # noqa: F401
import pytest


@pytest.fixture(params=["claude-code", "codex"])
def program(request, tmp_path, monkeypatch):
    """Put the stand-in on PATH. Return the name of the agent and the stand-in's home folder."""
    home = tmp_path / "cli home"
    home.mkdir()
    (home / "sessions").mkdir()
    (home / "models_cache.json").write_text(
        json.dumps(
            {"models": [{"slug": "sample", "tool_mode": "exec", "supports_search_tool": True}]}
        )
    )
    monkeypatch.setenv("CODEX_HOME", str(home))
    monkeypatch.setenv("PATH", str(home))
    name = "claude" if request.param == "claude-code" else "codex"
    script = Path(__file__).with_name("program.py")
    if os.name == "nt":
        (home / (name + ".cmd")).write_text(f'@"{sys.executable}" "{script}" {name} %*\n')
    else:
        file = home / name
        file.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" {name} "$@"\n')
        file.chmod(0o700)
    return request.param, home
