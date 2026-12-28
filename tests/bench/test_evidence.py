# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which tool results reach the grader through the benchmark command."""

import json
from pathlib import Path

import pytest

from hournull.cli import main
from hournull.models import ToolCall

from .test_grading import block
from .test_runner import bench as bench
from .test_runner import data
from .test_runner import insert as insert
from .test_runner import store as store


def test_refused_evidence(bench, question, insert, monkeypatch):
    import scripted

    insert(message="witness")
    for name, wording in zip("ab", ["Read", "Next"], strict=True):
        question(
            name, "value_set", "select 'witness'", wording=wording, keys={"default": ["witness"]}
        )
    original = scripted.Scripted.turn

    async def turn(self, conv):
        reply = await original(self, conv)
        if not reply.tool_calls:
            reply.text = block("value_set", ["witness"])
            if "results" in conv.history[-2]:
                reply.stopped = "refusal"
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    assert main(bench) == 0
    refused, later = data()["runs"]
    assert refused["label"] == "correct" and refused["stopped"] == "refusal"
    assert refused["ungrounded"] == 0
    assert later["ungrounded"] == 1
    assert data()["summary"]["ungrounded_answers"] == 1


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), "\ud83d"])
@pytest.mark.parametrize("make_call", [ToolCall.from_input, ToolCall])
def test_invalid_arguments(bench, question, put, monkeypatch, bad, make_call):
    import scripted

    put()
    question(wording="Read", keys={"default": 1})
    original = scripted.Scripted.turn

    async def turn(self, conv):
        reply = await original(self, conv)
        if reply.tool_calls:
            reply.tool_calls[0] = make_call("a", "search_events", {"where": [{"value": bad}]})
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    assert main(bench) == 0
    (run,) = data()["runs"]
    assert run["label"] == "correct" and run["tool_calls"] == 0
    assert data()["summary"]["scored"] == 1
    history = json.loads(Path("requests").read_text().splitlines()[-1])[1]
    assert history[-1]["results"][0] == "Tool arguments must be valid JSON."


@pytest.mark.parametrize("retry", [True, False])
def test_interrupted_evidence(bench, question, insert, monkeypatch, retry):
    import scripted

    from hournull.bench import reference
    from hournull.models import RetryableError

    insert(message="witness")
    for name in "ab":
        question(name, "value_set", "select 'witness'", wording=name, keys={"default": ["witness"]})
    original = scripted.Scripted.turn
    clock = 0
    monkeypatch.setattr(reference, "monotonic", lambda: clock)
    calls = 0

    async def turn(self, conv):
        nonlocal calls, clock
        calls += 1
        reply = await original(self, conv)
        if calls == 1:
            reply.tool_calls = [ToolCall("read", "search_events", {})]
        elif calls == 2:
            if retry:
                raise RetryableError(retry_after=0)
            clock += 61
        else:
            reply.text = block("value_set", ["witness"])
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    assert main([*bench, "--cap-minutes", "1"]) == 0
    first, later = data()["runs"]
    assert first["attempts"] == (2 if retry else 1)
    assert first["label"] == ("correct" if retry else "timed out")
    assert later["label"] == "correct"
    assert later["ungrounded"] == (1 if retry else 0)
