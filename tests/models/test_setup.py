# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Start every registered provider without replacing its documented endpoint."""

import asyncio
import json
import os
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import httpx2
import pytest

from hournull.models import ProviderError, ToolResult
from hournull.models.connection import providers
from hournull.plugins import Registry

KEY = "made-up-credential"
SETUPS = {
    "anthropic": ({"ANTHROPIC_API_KEY": KEY}, "api.anthropic.com"),
    "bedrock": ({"AWS_REGION": "us-east-1"}, "bedrock-runtime.us-east-1.amazonaws.com"),
    "vertex": (
        {"CLOUD_ML_REGION": "global", "ANTHROPIC_VERTEX_PROJECT_ID": "demo"},
        "aiplatform.googleapis.com",
    ),
    "foundry": (
        {"ANTHROPIC_FOUNDRY_RESOURCE": "example", "ANTHROPIC_FOUNDRY_API_KEY": KEY},
        "example.services.ai.azure.com",
    ),
    "openai": ({"OPENAI_API_KEY": KEY}, "api.openai.com"),
    "azure": (
        {"AZURE_OPENAI_API_KEY": KEY, "AZURE_OPENAI_ENDPOINT": "https://example.openai.azure.com"},
        "example.openai.azure.com",
    ),
    "meta": ({"MODEL_API_KEY": KEY}, "api.meta.ai"),
    "xai": ({"XAI_API_KEY": KEY}, "api.grok.com"),
    "openrouter": ({"OPENROUTER_API_KEY": KEY}, "openrouter.ai"),
    "ollama": ({}, "localhost"),
    "vllm": ({}, "localhost"),
    "google": ({"GEMINI_API_KEY": KEY}, "generativelanguage.googleapis.com"),
    "google-cloud": ({"GOOGLE_CLOUD_PROJECT": "demo"}, "aiplatform.googleapis.com"),
    "deepseek": ({"DEEPSEEK_API_KEY": KEY}, "api.deepseek.com"),
    "kimi": ({"MOONSHOT_API_KEY": KEY}, "api.moonshot.ai"),
    "qwen": ({"DASHSCOPE_API_KEY": KEY}, "dashscope-intl.aliyuncs.com"),
    "glm": ({"ZAI_API_KEY": KEY}, "api.z.ai"),
    "mistral": ({"MISTRAL_API_KEY": KEY}, "api.mistral.ai"),
    "ollama-chat": ({}, "localhost"),
    "vllm-chat": ({}, "localhost"),
    "converse": ({"AWS_REGION": "us-east-1"}, "bedrock-runtime.us-east-1.amazonaws.com"),
}


def build(provider):
    """Return the connection to a provider for a model named demo."""
    family = providers[provider]["family"]
    return Registry().build(
        "models",
        family,
        {},
        provider=providers[provider].get("provider", provider),
        model="demo",
        params={"max_tokens": 10} if family == "anthropic-messages" else {},
    )


@pytest.mark.parametrize("provider", providers)
def test_ordinary_setup(provider):
    paths = {
        "anthropic": "/v1/messages",
        "foundry": "/anthropic/v1/messages",
        "bedrock": "/model/demo/invoke",
        "vertex": "/v1/projects/demo/locations/global/publishers/anthropic/models/demo:rawPredict",
        "openai": "/v1/responses",
        "azure": "/openai/v1/responses",
        "xai": "/v1/responses",
        "meta": "/v1/responses",
        "openrouter": "/api/v1/responses",
        "ollama": ":11434/v1/responses",
        "vllm": ":8000/v1/responses",
        "google": "/v1beta/interactions",
        "google-cloud": "/v1/projects/demo/locations/global/interactions",
        "deepseek": "/chat/completions",
        "qwen": "/compatible-mode/v1/chat/completions",
        "kimi": "/v1/chat/completions",
        "glm": "/api/paas/v4/chat/completions",
        "mistral": "/v1/chat/completions",
        "ollama-chat": ":11434/v1/chat/completions",
        "vllm-chat": ":8000/v1/chat/completions",
        "converse": "/model/demo/converse",
    }
    seen = []

    async def send(client, request, **kwargs):
        seen.append((str(request.url), json.loads(request.content)))
        return httpx2.Response(
            400,
            request=request,
            json={"error": {"code": 400, "message": "Rejected"}, "message": "Rejected"},
        )

    credentials = SimpleNamespace(
        expired=False, token=KEY, refresh=lambda request: None, quota_project_id=None
    )
    env, host = SETUPS[provider]
    if provider in ("bedrock", "converse"):
        env = dict(env, AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true")
    with (
        patch.dict(os.environ, env, clear=True),
        patch("google.auth.default", return_value=(credentials, "demo")),
        patch.object(httpx2.AsyncClient, "send", send),
    ):
        adapter = build(provider)
        assert adapter.endpoint == host
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "test")
        with pytest.raises(ProviderError):
            asyncio.run(asyncio.wait_for(adapter.turn(conv), 10))
        ((url, body),) = seen
        scheme = "http" if host == "localhost" else "https"
        assert url == f"{scheme}://{host}{paths[provider]}"
        assert "tools" not in body and "toolConfig" not in body


@pytest.mark.parametrize("provider", providers)
def test_missing_login(provider):
    route = providers[provider]
    env = dict(SETUPS[provider][0])
    if "key" in route:
        env.pop(route["key"], None)
        if "local_placeholder" in route:
            env[route["address"]] = "https://example.org/v1"
        expected = route["key"]
    elif provider in ("vertex", "google-cloud"):
        expected = "Application Default Credentials"
    else:
        expected = "AWS credentials"
    with (
        patch.dict(os.environ, env, clear=True),
        patch("google.auth.default", side_effect=RuntimeError(KEY)),
        patch("boto3.Session") as session,
        pytest.raises(ValueError, match=expected) as caught,
    ):
        session.return_value.get_credentials.return_value = None
        build(provider)
    assert KEY not in str(caught.value)


def test_profile_region():
    with (
        patch.dict(os.environ, {"AWS_PROFILE": "example"}, clear=True),
        patch("boto3.Session") as session,
    ):
        session.return_value.region_name = "eu-west-1"
        assert build("bedrock").endpoint == "bedrock-runtime.eu-west-1.amazonaws.com"


@pytest.mark.parametrize("provider", ["anthropic", "openai"])
def test_sdk_has_no_time_limit(provider):
    seen = []

    async def send(client, request, **kwargs):
        seen.append(request.extensions["timeout"])
        return httpx2.Response(200, request=request, json={"content": [], "output": []})

    env = dict(SETUPS[provider][0])
    env[providers[provider]["address"]] = "http://127.0.0.1"
    with patch.dict(os.environ, env, clear=True), patch.object(httpx2.AsyncClient, "send", send):
        adapter = build(provider)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        asyncio.run(adapter.turn(conv))
        assert len(seen) == 1 and set(seen[0].values()) == {None}


@pytest.mark.parametrize("provider,bad", [("openai", "{"), ("openai", "[]"), ("anthropic", [])])
def test_argument_error_replays(provider, bad):
    messages = provider == "anthropic"
    item = (
        {"type": "tool_use", "id": "call", "name": "read", "input": bad}
        if messages
        else {"type": "function_call", "call_id": "call", "name": "read", "arguments": bad}
    )
    result = {"content": [item]} if messages else {"output": [item]}
    env = dict(SETUPS[provider][0])
    env[providers[provider]["address"]] = "http://127.0.0.1"
    with patch.dict(os.environ, env, clear=True):
        adapter = build(provider)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        with patch.object(adapter.connection, "send", return_value=result):
            turn = asyncio.run(adapter.turn(conv))
        (call,) = turn.tool_calls
        assert (call.id, call.name) == ("call", "read")
        assert call.arguments is None and "JSON object" in call.error
        adapter.add_tool_results(conv, [ToolResult(call.id, call.error, True)])
        replay = conv.history[1]["content"][0] if messages else conv.history[1]
        assert replay == item
        assert (replay["input"] if messages else replay["arguments"]) == bad


@pytest.mark.parametrize("provider", ["bedrock", "vertex"])
def test_sdk_login(provider):
    session_value = uuid4().hex
    env = dict(SETUPS[provider][0])
    env[providers[provider]["address"]] = "http://127.0.0.1"
    if provider == "bedrock":
        env["AWS_ACCESS_KEY_ID"] = KEY
        env["AWS_SECRET_ACCESS_KEY"] = uuid4().hex
        env["AWS_SESSION_TOKEN"] = session_value
    credentials = SimpleNamespace(expired=False, token=KEY, refresh=lambda request: None)
    observed = []

    async def send(client, request, **kwargs):
        observed.append(request.headers["authorization"])
        return httpx2.Response(
            400,
            request=request,
            json={
                "error": {
                    "message": "Rejected " + KEY + " " + session_value
                    if provider == "bedrock"
                    else "Rejected " + KEY
                }
            },
        )

    with (
        patch.dict(os.environ, env, clear=True),
        patch("google.auth.default", return_value=(credentials, "demo")),
        patch.object(httpx2.AsyncClient, "send", send),
    ):
        adapter = build(provider)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        with pytest.raises(ProviderError, match="Rejected") as caught:
            asyncio.run(adapter.turn(conv))
        assert KEY in observed[0]
        assert KEY not in str(caught.value) and session_value not in str(caught.value)


@pytest.mark.parametrize("provider", ["anthropic", "openai", "google", "deepseek", "converse"])
def test_sdk_error_names_class(provider):
    env = dict(SETUPS[provider][0])
    if provider == "converse":
        env.update(AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true")
    with patch.dict(os.environ, env, clear=True):
        adapter = build(provider)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "one")
        target = getattr(adapter, "connection", adapter)
        with (
            patch.object(target, "send", side_effect=RuntimeError(KEY)),
            pytest.raises(ProviderError, match="RuntimeError") as error,
        ):
            asyncio.run(adapter.turn(conv))
        assert KEY not in str(error.value)
        assert len(conv.history) == 1
