# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise installed model factories over loopback with documented protocol examples."""

import asyncio
import json
import os
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest

from hournull.models import ProviderError, RetryableError, ToolCall, ToolResult, ToolSpec
from hournull.models.connection import providers
from hournull.plugins import Registry

FOLDER = Path(__file__).parent
SOURCES = tomllib.loads((FOLDER / "sources.toml").read_text(encoding="utf8"))
CALLS = json.loads((FOLDER / "calls.json").read_text(encoding="utf8"))
USAGE = json.loads((FOLDER / "usage.json").read_text(encoding="utf8"))
KEY = "made-up-credential"
ROUTES = [
    ("anthropic", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "/v1/messages"),
    (
        "foundry",
        "ANTHROPIC_FOUNDRY_API_KEY",
        "ANTHROPIC_FOUNDRY_BASE_URL",
        "/anthropic/v1/messages",
    ),
    ("bedrock", "AWS_BEARER_TOKEN_BEDROCK", "ANTHROPIC_BEDROCK_BASE_URL", "/model/demo/invoke"),
    (
        "bedrock",
        "AWS_BEARER_TOKEN_BEDROCK",
        "ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
        "/anthropic/v1/messages",
    ),
    (
        "vertex",
        None,
        "ANTHROPIC_VERTEX_BASE_URL",
        "/v1/projects/project/locations/global/publishers/anthropic/models/demo:rawPredict",
    ),
    ("openai", "OPENAI_API_KEY", "OPENAI_BASE_URL", "/v1/responses"),
    ("openai", "OPENAI_API_KEY", "OPENAI_BASE_URL", "/account/openai/responses"),
    ("azure", "AZURE_OPENAI_API_KEY", "AZURE_OPENAI_ENDPOINT", "/openai/v1/responses"),
    ("xai", "XAI_API_KEY", "HOURNULL_XAI_BASE_URL", "/v1/responses"),
    ("meta", "MODEL_API_KEY", "HOURNULL_META_BASE_URL", "/v1/responses"),
    ("openrouter", "OPENROUTER_API_KEY", "HOURNULL_OPENROUTER_BASE_URL", "/api/v1/responses"),
    ("ollama", "OLLAMA_API_KEY", "HOURNULL_OLLAMA_BASE_URL", "/v1/responses"),
    ("vllm", "VLLM_API_KEY", "HOURNULL_VLLM_BASE_URL", "/v1/responses"),
]


def compact(value):
    """Return a value as JSON bytes without spaces between items or after colons."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


@pytest.mark.parametrize("provider", ["ollama", "vllm"])
def test_local_endpoint_without_authentication(provider):
    field = f"HOURNULL_{provider.upper()}_BASE_URL"
    with patch.dict(os.environ, {field: "http://127.0.0.1/v1"}, clear=True):
        adapter = Registry().build(
            "models", "openai-responses", {}, provider=provider, model="demo", params={}
        )
        assert adapter.endpoint == "127.0.0.1"


def test_foundry_resource():
    env = {"ANTHROPIC_FOUNDRY_RESOURCE": "example", "ANTHROPIC_FOUNDRY_API_KEY": KEY}
    with patch.dict(os.environ, env, clear=True):
        adapter = Registry().build(
            "models",
            "anthropic-messages",
            {},
            provider="foundry",
            model="demo",
            params={"max_tokens": 100},
        )
        assert adapter.endpoint == "example.services.ai.azure.com"


@pytest.mark.parametrize("provider,key,address,path", ROUTES)
def test_wire(provider, key, address, path):
    asyncio.run(asyncio.wait_for(exchange(provider, key, address, path), 15))


async def exchange(provider, key, address, path):
    """Hold one conversation with errors and a cancelled request, and check every request."""
    messages = not path.endswith("responses")
    family = "anthropic-messages" if messages else "openai-responses"
    params = {"max_tokens": 100} if messages else {}
    requests = []
    pending = asyncio.Event()
    source = SOURCES[provider]
    case = CALLS["anthropic" if "MANTLE" in address else source["example"]]
    ids = case["ids"]
    output = case["output"]
    first = (
        {"role": "assistant", "type": "message", "stop_reason": "tool_use", "content": output}
        if messages
        else {"object": "response", "status": "completed", "output": output}
    )
    visible = "Hi! My name is Claude." if messages else "The capital of France is **Paris**."
    answer = (
        {
            "role": "assistant",
            "type": "message",
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": visible, "citations": None}],
        }
        if messages
        else {
            "object": "response",
            "status": "completed",
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": visible, "annotations": []}],
                }
            ],
        }
    )
    counts = USAGE[source["usage"]]
    if path.endswith("invoke"):
        counts = {"raw": {"input_tokens": 106, "output_tokens": 1}, "total": 107}
    usage = counts["raw"]
    partial = {k: v for k, v in usage.items() if k != "output_tokens_details"}
    errors = {
        400: (
            "invalid_request_error",
            "This model does not support assistant message prefill." if messages else "Bad request",
        ),
        429: (
            "rate_limit_error",
            "You have reached your API usage limits"
            if messages
            else "Rate limit reached for requests",
        ),
        503: (
            "api_error" if messages else "service_unavailable_error",
            "Model temporarily overloaded",
        ),
    }
    statuses = [200, 400, 429, 503, None, 200, 200]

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
            if status is None:
                pending.set()
                await reader.read()
                return
            result = first if len(requests) == 1 else answer
            if status == 200:
                payload = compact(dict(result, usage=usage if len(requests) == 1 else partial))
            else:
                error_type, reason = errors[status]
                failure = {"error": {"type": error_type, "message": reason + " " + KEY}}
                if messages:
                    failure["type"] = "error"
                payload = compact(failure)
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
    if path.startswith("/anthropic"):
        base += "/anthropic"
    elif provider == "openrouter":
        base += "/api/v1"
    elif path.startswith("/account"):
        base += "/account/openai"
    elif provider in {"openai", "vertex", "xai", "meta", "ollama", "vllm"}:
        base += "/v1/"
    env = {
        address: base,
        "AWS_REGION": "us-east-1",
        "CLOUD_ML_REGION": "global",
        "ANTHROPIC_VERTEX_PROJECT_ID": "project",
    }
    if key:
        env[key] = KEY
    async with server:
        with patch.dict(os.environ, env, clear=True), patch("google.auth.default") as adc:
            if provider == "vertex":
                from types import SimpleNamespace

                adc.return_value = (
                    SimpleNamespace(expired=False, token=KEY, refresh=lambda request: None),
                    "project",
                )
            adapter = Registry().build(
                "models", family, {}, provider=provider, model="demo", params=params
            )
            assert adapter.endpoint == "127.0.0.1"
            assert KEY not in repr(adapter.params)
            schema = {
                "type": "object",
                "properties": {
                    k: {"type": "string" if isinstance(v, str) else "number"}
                    for k, v in case["args"][0].items()
                },
                "required": list(case["args"][0]),
            }
            tool = ToolSpec(case["name"], case["name"].replace("_", " ").capitalize() + ".", schema)
            conv = adapter.new_conversation("system", [tool])
            question = "Use the tool for both inputs. " + json.dumps(case["args"])
            adapter.add_question(conv, question)
            turn = await adapter.turn(conv)
            assert turn.tool_calls == [
                ToolCall(i, case["name"], a) for i, a in zip(ids, case["args"], strict=True)
            ]
            assert (
                turn.text == "" and turn.usage_raw == usage and turn.token_total == counts["total"]
            )
            retry = conv.copy()
            retry.tools[0].input_schema.clear()
            retry.history[0]["content"] = "changed"
            assert conv.tools[0].input_schema and conv.history[0]["content"] == question
            adapter.add_tool_results(
                conv, [ToolResult(ids[0], "done"), ToolResult(ids[1], "time limit reached", True)]
            )
            adapter.add_question(conv, "two")
            before = conv.copy()
            for status, kind in zip(
                errors, (ProviderError, RetryableError, RetryableError), strict=True
            ):
                with pytest.raises(kind, match=errors[status][1]) as error:
                    await adapter.turn(conv)
                assert type(error.value) is kind and KEY not in str(error.value)
            task = asyncio.create_task(adapter.turn(conv))
            await pending.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, 10)
            assert conv == before
            final = await adapter.turn(conv)
            assert final.text == visible and final.usage_raw == partial
            assert final.usage.output_visible is None and final.usage.output_reasoning is None
            assert final.token_total == counts["total"]
            adapter.add_question(conv, "three")
            await adapter.turn(conv)
    assert len(requests) == len(statuses)
    for index, (header, body) in enumerate(requests):
        assert header.startswith(f"POST {path} ".encode()) and KEY.encode() in header
        data = json.loads(body)
        assert data["system" if messages else "instructions"] == "system"
        expected = {"name": tool.name, "description": tool.description}
        if messages:
            expected["input_schema"] = schema
        else:
            expected.update(type="function", parameters=schema)
        assert data["tools"] == [expected]
        history = data["messages" if messages else "input"]
        assert history[0] == {"role": "user", "content": question}
        assert KEY.encode() not in body
        if messages:
            if path.endswith("invoke"):
                assert "cache_control" not in data
                assert data["anthropic_version"] == providers["bedrock"]["runtime_version"]
            else:
                assert data["cache_control"] == {"type": "ephemeral"}
        elif provider in {"openai", "azure", "xai", "meta"}:
            assert data["store"] is False and data["include"] == ["reasoning.encrypted_content"]
        elif provider == "openrouter":
            plugins = data["plugins"]
            disabled = {plugin["id"] for plugin in plugins}
            # The Responses schema lists these plugins with an enabled switch.
            assert {
                "web",
                "file-parser",
                "response-healing",
                "armor",
                "context-compression",
                "fusion",
            } <= disabled
            assert all(plugin["enabled"] is False for plugin in plugins)
        elif provider == "vllm":
            assert data["store"] is False
        if not index:
            continue
        if index == len(statuses) - 1:
            assert history[-1] == {"role": "user", "content": "three"}
            prior = (
                [{"role": "assistant", "content": answer["content"]}]
                if messages
                else answer["output"]
            )
            assert history[-len(prior) - 1 : -1] == prior
        else:
            assert body == requests[1][1]
        if messages:
            assert compact(output) in body
            assert history[2] == {
                "role": "user",
                "content": [
                    dict(type="tool_result", tool_use_id=ids[0], content="done", is_error=False),
                    dict(
                        type="tool_result",
                        tool_use_id=ids[1],
                        content="time limit reached",
                        is_error=True,
                    ),
                    dict(type="text", text="two"),
                ],
            }
        else:
            assert compact(output)[1:-1] in body
            start = 1 + len(output)
            assert history[start : start + 3] == [
                dict(type="function_call_output", call_id=ids[0], output="done"),
                dict(type="function_call_output", call_id=ids[1], output="time limit reached"),
                dict(role="user", content="two"),
            ]
