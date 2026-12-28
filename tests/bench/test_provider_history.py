# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Follow a shared incident through the provider's serialized requests."""

import json
from pathlib import Path

import httpx2
import pytest

from hournull.cli import main

from .test_runner import bench as bench
from .test_runner import data
from .test_runner import insert as insert
from .test_runner import store as store

ANSWER = '```answer\n{"type":"count","value":1}\n```'


@pytest.mark.parametrize("case", ["empty", "surrogate_text", "surrogate_call"])
def test_claude_history(bench, question, put, monkeypatch, case):
    put()
    for name in "abcde":
        question(name, wording=name, query="select 1", keys={"default": 1})
    requests = []

    async def send(client, request, **kwargs):
        messages = json.loads(request.content)["messages"]
        requests.append(messages)
        if any(not m["content"] for m in messages[:-1]):
            return httpx2.Response(400, request=request, json={"error": {"message": "Empty reply"}})
        content = [{"type": "text", "text": ANSWER}]
        reason = "end_turn"
        if len(requests) == 2:
            if case == "empty":
                content = []
            elif case == "surrogate_text":
                content[0]["text"] = "Odd \ud83d byte.\n" + ANSWER
            else:
                arg = {"where": [{"field": "user", "op": "eq", "value": "\ud83d"}]}
                content = [dict(type="tool_use", id="t1", name="search_events", input=arg)]
                reason = "tool_use"
        return httpx2.Response(
            200,
            request=request,
            headers={"content-type": "application/json"},
            content=json.dumps(dict(content=content, stop_reason=reason)).encode(),
        )

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1")
    bench[2], bench[4] = "anthropic-messages", "anthropic"
    assert main([*bench, "--model-params", '{"max_tokens":100}']) == 0
    runs = data()["runs"]
    assert [r["label"] for r in runs] == [
        "correct",
        "wrong" if case == "empty" else "correct",
        "correct",
        "correct",
        "correct",
    ]
    transcript = json.loads(Path("out", runs[1]["transcript"]).read_bytes())
    if case == "empty":
        assert [b["text"][0] for b in requests[2][-1]["content"]] == ["b", "c"]
    elif case == "surrogate_text":
        assert "\ud83d" in transcript[1]["text"]
        assert r"\ud83d" in requests[2][-2]["content"][0]["text"]
    else:
        assert runs[1]["tool_calls"] == 0
        assert requests[2][-1]["content"][0]["content"] == "Tool arguments must be valid JSON."
        assert requests[2][-2]["content"][0]["input"]["where"][0]["value"] == r"\ud83d"
        assert transcript[1]["tool_calls"][0]["arguments"]["where"][0]["value"] == "\ud83d"


@pytest.mark.parametrize(
    "provider,error",
    [
        ("azure", {"code": "content_filter", "message": "The response was filtered"}),
        (
            "openai",
            {
                "code": "invalid_prompt",
                "message": "Invalid prompt: your prompt was flagged as potentially violating "
                "our usage policy. Please try again with a different prompt.",
            },
        ),
        ("openai", {"type": "content_filter", "message": "The request was rejected as high risk"}),
        ("openai", {"code": "data_inspection_failed"}),
        ("openai", {"code": "1301"}),
    ],
)
def test_filtered_prompt(bench, question, insert, monkeypatch, provider, error):
    insert(2, message="witness")
    for name in "abcde":
        question(name, wording="Q-" + name, query="select 1", keys={"default": 1})
    requests = []

    async def send(client, request, **kwargs):
        history = json.loads(request.content)["input"]
        requests.append(history)
        if "witness" in str(history):
            return httpx2.Response(400, request=request, json={"error": error})
        if "Q-b" in str(history[-1]):
            output = [
                dict(type="function_call", call_id="c1", name="search_events", arguments="{}")
            ]
        else:
            content = [dict(type="output_text", text=ANSWER)]
            output = [dict(type="message", role="assistant", content=content)]
        return httpx2.Response(200, request=request, json=dict(status="completed", output=output))

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    if provider == "azure":
        monkeypatch.setenv("AZURE_OPENAI_API_KEY", "dummy")
        monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "http://127.0.0.1")
    else:
        monkeypatch.setenv("OPENAI_API_KEY", "dummy")
        monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1")
    bench[2], bench[4] = "openai-responses", provider
    assert main(bench) == 0
    runs = data()["runs"]
    assert [r["label"] for r in runs] == ["correct", "wrong", "correct", "correct", "correct"]
    assert runs[1]["stopped"].startswith("content_filter")
    assert "Q-a" in str(requests[-1]) and "Q-b" not in str(requests[-1])
