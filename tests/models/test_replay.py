# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Drive the installed SDKs with signed steps and parallel calls over loopback."""

import asyncio
import json
import os
import tomllib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx2
import pytest

from hournull.models import ProviderError, RetryableError, ToolCall, ToolResult, ToolSpec
from hournull.models.connection import providers
from hournull.plugins import Registry

EXAMPLES = tomllib.loads(Path(__file__).with_name("tool_examples.toml").read_text("ascii"))
KEY = "made-up-credential"
IDS = ["tooluse_a", "tooluse_b"]
THINK = {"type": "thinking", "thinking": [{"type": "text", "text": "hidden"}]}


def examples(route, case, signed):
    """Return a reply with two tool calls, a final reply, the usage and its token total."""
    name = case["name"]
    pairs = list(zip(IDS, case["args"], strict=True))
    if route.startswith("google"):
        steps = [{"type": "thought", "signature": "signed+/="}]
        steps.extend(dict(type="function_call", id=i, name=name, arguments=a) for i, a in pairs)
        if signed:
            steps[1]["signature"] = "call+/="
        answer = [{"type": "model_output", "content": [{"type": "text", "text": "done"}]}]
        usage = dict(
            total_input_tokens=62,
            total_output_tokens=171,
            total_thought_tokens=297,
            total_tokens=530,
        )
        return {"steps": steps}, {"steps": answer}, usage, 530
    if route == "converse":
        blocks = [
            {"reasoningContent": {"reasoningText": {"text": "hidden", "signature": "sig+/="}}},
            {"reasoningContent": {"redactedContent": "AQI="}},
        ]
        blocks.extend({"toolUse": {"toolUseId": i, "name": name, "input": a}} for i, a in pairs)

        def response(content):
            return {"output": {"message": {"role": "assistant", "content": content}}}

        return (
            response(blocks),
            response([{"text": "done"}]),
            dict(inputTokens=47, outputTokens=20, totalTokens=67),
            67,
        )
    message = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            dict(id=i, type="function", function=dict(name=name, arguments=json.dumps(a)))
            for i, a in pairs
        ],
    }
    answer = {"role": "assistant", "content": "done"}
    if route == "mistral":
        message["content"] = [THINK]
        answer["content"] = [THINK, {"type": "text", "text": "done"}]
    else:
        field = "reasoning" if route in ("vllm-chat", "ollama-chat") else "reasoning_content"
        message[field] = "hidden"
        answer[field] = "hidden"
    usage = dict(
        prompt_tokens=77,
        completion_tokens=1114,
        total_tokens=1191,
        completion_tokens_details={"reasoning_tokens": 5},
    )
    return {"choices": [{"message": message}]}, {"choices": [{"message": answer}]}, usage, 1191


def verify(route, data, first, answer, last):
    """Check that a request repeats the history of the conversation unchanged."""
    if route.startswith("google"):
        assert data["store"] is False and data["system_instruction"] == "system"
        history = data["input"]
        assert history[0] == {"type": "user_input", "content": [{"type": "text", "text": "one"}]}
        assert history[1:4] == first["steps"]
        assert history[4:6] == [
            dict(
                type="function_result",
                call_id=i,
                name=EXAMPLES[route]["name"],
                result=text,
                is_error=error,
            )
            for i, text, error in [(IDS[0], "ok", False), (IDS[1], "time limit reached", True)]
        ]
        assert history[6]["content"][0]["text"] == "two"
        if last:
            assert history[7:-1] == answer["steps"]
    elif route == "converse":
        assert data["system"] == [{"text": "system"}]
        history = data["messages"]
        assert history[0] == {"role": "user", "content": [{"text": "one"}]}
        assert history[1] == first["output"]["message"]
        results = history[2]["content"]
        assert results == [
            {"toolResult": {"toolUseId": IDS[0], "content": [{"text": "ok"}], "status": "success"}},
            {
                "toolResult": {
                    "toolUseId": IDS[1],
                    "content": [{"text": "time limit reached"}],
                    "status": "error",
                }
            },
            {"text": "two"},
        ]
        if last:
            assert history[3] == answer["output"]["message"]
    else:
        history = data["messages"]
        assert history[:2] == [
            {"role": "system", "content": "system"},
            {"role": "user", "content": "one"},
        ]
        assert history[2] == first["choices"][0]["message"]
        assert history[3:5] == [
            {"role": "tool", "tool_call_id": i, "content": t}
            for i, t in zip(IDS, ["ok", "time limit reached"], strict=True)
        ]
        assert history[5] == {"role": "user", "content": "two"}
        if last:
            assert history[6] == answer["choices"][0]["message"]


@pytest.mark.parametrize(
    "route,signed", [(r, False) for r in EXAMPLES] + [("google", True), ("google-cloud", True)]
)
def test_replay(route, signed):
    asyncio.run(asyncio.wait_for(exchange(route, signed), 30))


async def exchange(route, signed):
    """Hold one conversation with errors, a lost connection and a cancelled request."""
    case = EXAMPLES[route]
    first, answer, usage, total = examples(route, case, signed)
    partial = {
        k: v
        for k, v in usage.items()
        if k not in ("completion_tokens_details", "total_thought_tokens")
    }
    requests = []
    pending = asyncio.Event()
    closed = asyncio.Event()
    statuses = [200, 400, 429, 503, "disconnect", None, 200, 200]

    async def serve(reader, writer):
        try:
            header = await reader.readuntil(b"\r\n\r\n")
            size = next(
                int(line.split(b":")[1])
                for line in header.lower().splitlines()
                if line.startswith(b"content-length:")
            )
            body = await reader.readexactly(size)
            requests.append((header, body))
            status = statuses[len(requests) - 1]
            if status == "disconnect":
                return
            if status is None:
                pending.set()
                await reader.read()
                closed.set()
                return
            if status == 200:
                response = (
                    dict(first, usage=usage) if len(requests) == 1 else dict(answer, usage=partial)
                )
            else:
                message = f"Rejected {status} {KEY}"
                response = {"message": message, "error": {"code": status, "message": message}}
            payload = json.dumps(response).encode()
            writer.write(
                (
                    f"HTTP/1.1 {status} Reply\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n"
                ).encode()
                + payload
            )
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    base = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    if case["path"].endswith("/chat/completions"):
        base += case["path"].removesuffix("/chat/completions")
    env = {
        case["address"]: base,
        "AWS_REGION": "us-east-1",
        "AWS_EC2_METADATA_DISABLED": "true",
        "GOOGLE_CLOUD_PROJECT": "demo",
    }
    if case["key"]:
        env[case["key"]] = KEY
    if route == "converse":
        env["AWS_SECRET_ACCESS_KEY"] = KEY
    credentials = SimpleNamespace(expired=False, token=KEY, quota_project_id=None)
    config = providers[route]
    async with server:
        with (
            patch.dict(os.environ, env, clear=True),
            patch("google.auth.default", return_value=(credentials, "demo")),
        ):
            adapter = Registry().build(
                "models",
                config["family"],
                {},
                provider=config.get("provider", route),
                model="demo",
                params={},
            )
            assert adapter.endpoint == "127.0.0.1" and KEY not in repr(adapter.params)
            schema = {
                "type": "object",
                "properties": {k: {"type": "string"} for k in case["args"][0]},
            }
            tool = ToolSpec(case["name"], "Look up the requested value.", schema)
            conv = adapter.new_conversation("system", [tool])
            adapter.add_question(conv, "one")
            turn = await adapter.turn(conv)
            assert turn.text == "" and turn.usage_raw == usage and turn.token_total == total
            assert turn.tool_calls == [
                ToolCall(i, case["name"], a) for i, a in zip(IDS, case["args"], strict=True)
            ]
            retry = conv.copy()
            retry.tools[0].input_schema.clear()
            retry.history[0].clear()
            assert conv.tools[0].input_schema and conv.history[0]
            adapter.add_tool_results(
                conv, [ToolResult(IDS[0], "ok"), ToolResult(IDS[1], "time limit reached", True)]
            )
            adapter.add_question(conv, "two")
            before = conv.copy()
            for status, kind in [
                (400, ProviderError),
                (429, RetryableError),
                (503, RetryableError),
            ]:
                with pytest.raises(kind, match=f"Rejected {status}") as caught:
                    await adapter.turn(conv)
                assert type(caught.value) is kind and KEY not in str(caught.value)
            with pytest.raises(RetryableError):
                await adapter.turn(conv)
            task = asyncio.create_task(adapter.turn(conv))
            await pending.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 15)
            await asyncio.wait_for(closed.wait(), 15)
            assert conv == before
            final = await adapter.turn(conv)
            assert (
                final.text == "done" and final.usage_raw == partial and final.token_total == total
            )
            assert final.usage.output_reasoning is None and final.cost is None
            adapter.add_question(conv, "three")
            await adapter.turn(conv)
    assert len(requests) == len(statuses)
    for index, (header, body) in enumerate(requests):
        assert header.startswith(f"POST {case['path']} ".encode()) and KEY.encode() in header
        assert KEY.encode() not in body
        data = json.loads(body)
        description = "Look up the requested value."
        if route == "converse":
            spec = dict(name=case["name"], description=description, inputSchema={"json": schema})
            assert data["toolConfig"] == {"tools": [{"toolSpec": spec}]}
        else:
            function = dict(name=case["name"], description=description, parameters=schema)
            expected = (
                dict(type="function", **function)
                if route.startswith("google")
                else dict(type="function", function=function)
            )
            assert data["tools"] == [expected]
        if index:
            last = index == len(requests) - 1
            verify(route, data, first, answer, last)
            if not last:
                assert body == requests[1][1]
            elif route == "converse":
                prior = requests[1][1].split(b'"messages": ')[1].split(b'], "system"')[0]
                assert prior in body


@pytest.mark.parametrize("route", ["google", "converse", "deepseek"])
def test_invalid_arguments(route):
    config = providers[route]
    first, _, _, _ = examples(route, EXAMPLES[route], False)
    if route == "google":
        item = first["steps"][1]
        item["arguments"] = []
    elif route == "converse":
        first["usage"] = {}
        item = first["output"]["message"]["content"][2]["toolUse"]
        item["input"] = []
    else:
        item = first["choices"][0]["message"]["tool_calls"][0]["function"]
        item["arguments"] = "{"
    env = {
        "AWS_REGION": "us-east-1",
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_BEARER_TOKEN_BEDROCK": KEY,
        "GEMINI_API_KEY": KEY,
        "DEEPSEEK_API_KEY": KEY,
    }
    with patch.dict(os.environ, env, clear=True):
        adapter = Registry().build(
            "models",
            config["family"],
            {},
            provider=config.get("provider", route),
            model="demo",
            params={},
        )
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "one")
        target = getattr(adapter, "connection", adapter)
        with patch.object(target, "send", return_value=first):
            turn = asyncio.run(adapter.turn(conv))
        call = turn.tool_calls[0]
        assert call.id == IDS[0] and call.arguments is None and "JSON object" in call.error
        adapter.add_tool_results(conv, [ToolResult(call.id, call.error, True)])
        if route == "google":
            assert conv.history[2]["arguments"] == []
        elif route == "converse":
            assert conv.history[1]["content"][2]["toolUse"]["input"] == []
        else:
            assert conv.history[1]["tool_calls"][0]["function"]["arguments"] == "{"


ODD = "Odd \ud83d byte."


@pytest.mark.parametrize(
    "route,reply",
    [
        (
            "google",
            dict(
                status="completed",
                steps=[dict(type="model_output", content=[dict(type="text", text=ODD)])],
            ),
        ),
        (
            "converse",
            dict(
                output=dict(message=dict(role="assistant", content=[dict(text=ODD)])),
                stopReason="end_turn",
            ),
        ),
        (
            "deepseek",
            dict(choices=[dict(message=dict(role="assistant", content=ODD), finish_reason="stop")]),
        ),
    ],
)
def test_half_a_surrogate_pair(route, reply):
    config = providers[route]
    bodies = []

    async def send(client, request, **kwargs):
        bodies.append(json.loads(request.content))
        return httpx2.Response(
            200,
            request=request,
            headers={"content-type": "application/json"},
            content=json.dumps(reply).encode(),
        )

    env = {
        "AWS_REGION": "us-east-1",
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_BEARER_TOKEN_BEDROCK": KEY,
        "GEMINI_API_KEY": KEY,
        "DEEPSEEK_API_KEY": KEY,
    }

    async def exercise():
        adapter = Registry().build(
            "models",
            config["family"],
            {},
            provider=config.get("provider", route),
            model="demo",
            params={},
        )
        conv = adapter.new_conversation("system", [])
        for question in ("one", "two"):
            adapter.add_question(conv, question)
            assert (await adapter.turn(conv)).text == ODD
        return conv

    with patch.dict(os.environ, env, clear=True), patch.object(httpx2.AsyncClient, "send", send):
        conv = asyncio.run(exercise())
    # The history keeps what the model wrote. No service has to read text that is not Unicode.
    assert ODD in json.dumps(conv.history, ensure_ascii=False)
    sent = json.dumps(bodies[1], ensure_ascii=False)
    sent.encode("utf-8")
    assert r"Odd \\ud83d byte." in sent
