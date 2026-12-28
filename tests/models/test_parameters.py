# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which parameters a model connection requires and which it refuses."""

import os
from unittest.mock import patch

import pytest

from hournull.plugins import Registry


@pytest.mark.parametrize(
    "family,provider", [("anthropic-messages", "anthropic"), ("openai-responses", "openai")]
)
def test_controls(family, provider):
    registry = Registry()

    def build(name, model="demo", **params):
        return registry.build("models", family, {}, provider=name, model=model, params=params)

    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(ValueError, match=provider):
            build("unknown")
        for field in (
            "messages",
            "instructions",
            "tools",
            "tool_choice",
            "plugins",
            "store",
            "previous_response_id",
            "input",
            "include",
            "system",
            "conversation",
            "api_key",
        ):
            with pytest.raises(ValueError, match=field):
                build(provider, **{field: "override"})
        if provider == "anthropic":
            with pytest.raises(ValueError, match="max_tokens"):
                build(provider)
            os.environ["ANTHROPIC_BASE_URL"] = "http://127.0.0.1"
            with pytest.raises(ValueError, match="ANTHROPIC_API_KEY"):
                build(provider, max_tokens=1)
            os.environ["ANTHROPIC_API_KEY"] = "fake"
            cache = {"type": "ephemeral", "ttl": "1h"}
            adapter = build(provider, max_tokens=1, cache_control=cache)
            assert adapter.params == {"max_tokens": 1, "cache_control": cache}
        else:
            with pytest.raises(ValueError, match=":online"):
                build("openrouter", "demo:online")
            with pytest.raises(ValueError, match="OPENAI_API_KEY"):
                build(provider)


@pytest.mark.parametrize(
    "family,provider,params",
    [
        (
            "anthropic-messages",
            "anthropic",
            {"max_tokens": 32000, "fallbacks": [{"model": "claude-opus-5"}]},
        ),
        ("openai-responses", "openai", {"moderation": {"model": "other"}}),
        ("openai-responses", "openai", {"storage_routing": {}}),
        ("openai-responses", "openrouter", {"deferred_tools": []}),
        ("gemini-interactions", "google", {"environment": "other"}),
        ("gemini-interactions", "google", {"continuation_token": "other"}),
        ("gemini-interactions", "google", {"thread": "other"}),
        ("gemini-interactions", "google", {"compaction": "other"}),
        ("gemini-interactions", "google", {"resumption": "other"}),
        ("gemini-interactions", "google", {"cached_content": "other"}),
        ("gemini-interactions", "google", {"system_instruction": "other"}),
        ("gemini-interactions", "google", {"previous_interaction_id": "old"}),
        ("gemini-interactions", "google", {"generation_config": {"tool_choice": "any"}}),
        ("openai-chat", "qwen", {"enable_search": True}),
        ("openai-chat", "qwen", {"search_options": {}}),
        ("openai-responses", "openrouter", {"models": ["other:online"]}),
        ("openai-responses", "openrouter", {"route": "fallback"}),
        ("openai-chat", "kimi", {"messages": []}),
        ("openai-chat", "deepseek", {"reasoning_content": "other"}),
        ("openai-chat", "mistral", {"parallel_tool_calls": False}),
        ("bedrock-converse", "bedrock", {"toolConfig": {}}),
        ("bedrock-converse", "bedrock", {"additionalModelRequestFields": {"system": "other"}}),
    ],
)
def test_reserved_fields(family, provider, params):
    with (
        patch.dict(os.environ, {}, clear=True),
        pytest.raises(ValueError, match="hournull controls"),
    ):
        Registry().build("models", family, {}, provider=provider, model="demo", params=params)
