# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that an agent can resume a session and that a finished run leaves no process."""

import asyncio
import ctypes
import json
import os
import signal
from time import monotonic, sleep

import pytest

from hournull.agents.stream import AgentFailure
from hournull.plugins import Registry
from tests.agents.fixtures import program as program


def alive(pid):
    """Return whether the process still runs."""
    if os.name == "nt":
        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.restype = ctypes.c_void_p
        handle = kernel.OpenProcess(0x100000, False, pid)
        if not handle:
            return False
        try:
            return kernel.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 258
        finally:
            kernel.CloseHandle(ctypes.c_void_p(handle))
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def ended(pid):
    """Return whether the process ends within five seconds."""
    # A killed process keeps its number until the system has cleared it away.
    limit = monotonic() + 5
    while alive(pid):
        if monotonic() > limit:
            return False
        sleep(0.01)
    return True


@pytest.mark.parametrize("mode", ["retry", "pause", "outage"])
def test_resume(program, mode, monkeypatch, tmp_path):
    name, home = program
    monkeypatch.setenv("SCENARIO", mode)
    agent = Registry().build("agents", name, {})
    agent.describe("sample")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"mcpServers": {"hournull": {"command": "unused", "args": []}}}))

    # The pause fixture sleeps for 30 seconds after it writes the child PID.
    timeout = 15 if mode == "pause" else 60

    async def ask():
        with pytest.raises(AgentFailure) as caught:
            await agent.ask("one", "sample", config, monotonic() + timeout, None)
        failed = caught.value
        if mode == "pause":
            assert isinstance(failed.cause, TimeoutError)
            pid = int((home / "child").read_text())
            try:
                assert ended(pid)
            finally:
                if alive(pid):
                    os.kill(pid, signal.SIGTERM)
        else:
            assert type(failed.cause).__name__ == "RetryableError"
        assert failed.result.session
        result = await agent.ask("two", "sample", config, monotonic() + 60, failed.result.session)
        assert result.session == failed.result.session
        assert "answer" in result.final_text

    asyncio.run(ask())


@pytest.mark.parametrize("mode", ["linger", "child", "noise", "late", "reuse"])
def test_completed(program, mode, monkeypatch, tmp_path):
    name, home = program
    monkeypatch.setenv("SCENARIO", mode)
    agent = Registry().build("agents", name, {})
    agent.describe("sample")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"mcpServers": {"hournull": {"command": "unused", "args": []}}}))
    start = monotonic()
    result = asyncio.run(agent.ask("one", "sample", config, start + 12, None))
    assert "answer" in result.final_text and monotonic() - start < 11
    if mode == "late":
        assert result.token_total == 17
        assert "late" not in result.transcript_path.read_text()
        assert (home / "saved").exists()
    if mode == "child":
        assert ended(int((home / "child").read_text()))
    if mode == "reuse":
        assert result.tool_calls == 3
        assert result.tool_results == ["first", "", "last"]
        messages = json.loads(result.transcript_path.read_bytes())
        assert [m["tool"].split("__")[-1] for m in messages if "tool" in m] == [
            "count_by",
            "count_by",
            "describe_store",
        ]
    if mode == "noise":
        assert result.tool_results == (["", '{"resources":[]}', ""] if name == "codex" else [""])
