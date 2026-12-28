# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the token counts and costs taken from each provider's usage object."""

from decimal import Decimal

from hournull.models import Cost, NormalizedUsage, Turn
from hournull.models.usage import aggregate, measure


def test_messages():
    raw = dict(
        input_tokens=5,
        cache_read_input_tokens=7,
        cache_creation_input_tokens=3,
        output_tokens=11,
        output_tokens_details={"thinking_tokens": 4},
    )
    assert measure("anthropic-messages", "anthropic", raw) == (
        NormalizedUsage(5, 7, 3, 7, 4),
        26,
        None,
    )
    del raw["cache_creation_input_tokens"]
    assert measure("anthropic-messages", "anthropic", raw)[1] == 23
    raw["cache_read_input_tokens"] = None
    assert measure("anthropic-messages", "anthropic", raw)[1] == 16
    del raw["output_tokens"]
    assert measure("anthropic-messages", "anthropic", raw)[1] is None


def test_responses():
    raw = dict(
        input_tokens=20,
        output_tokens=8,
        cost_in_usd_ticks=1,
        cost=0.25,
        input_tokens_details={"cached_tokens": 6, "cache_write_tokens": 3},
        output_tokens_details={"reasoning_tokens": 5},
    )

    def turn(provider):
        return Turn("", [], raw.copy(), *measure("openai-responses", provider, raw))

    first = turn("xai")
    assert first.usage == NormalizedUsage(11, 6, 3, 3, 5)
    assert first.cost == Cost(Decimal("0.0000000001"), "USD")
    assert turn("openrouter").cost == Cost(Decimal("0.25"), "OpenRouter credits")
    assert turn("openai").cost is None
    del raw["output_tokens_details"]
    raw["total_tokens"] = 31
    assert aggregate([first, turn("xai")]) == (
        NormalizedUsage(22, 12, 6, None, None),
        59,
        Cost(Decimal("2e-10"), "USD"),
    )
    raw.clear()
    assert aggregate([first, turn("xai")]) == (
        NormalizedUsage(None, None, None, None, None),
        None,
        None,
    )


def test_interaction_counts():
    raw = dict(
        total_input_tokens=20, total_cached_tokens=3, total_output_tokens=8, total_thought_tokens=5
    )
    assert measure("gemini-interactions", "google", raw) == (
        NormalizedUsage(17, 3, None, 8, 5),
        33,
        None,
    )
    del raw["total_thought_tokens"]
    assert measure("gemini-interactions", "google", raw) == (
        NormalizedUsage(17, 3, None, 8, None),
        None,
        None,
    )


def test_chat_counts():
    raw = dict(
        prompt_tokens=20,
        completion_tokens=8,
        prompt_tokens_details={"cached_tokens": 6, "cache_write_tokens": 3},
        completion_tokens_details={"reasoning_tokens": 5},
    )
    assert measure("openai-chat", "kimi", raw) == (NormalizedUsage(11, 6, 3, 3, 5), 28, None)
    del raw["completion_tokens_details"]
    del raw["prompt_tokens_details"]["cache_write_tokens"]
    assert measure("openai-chat", "mistral", raw) == (
        NormalizedUsage(14, 6, None, None, None),
        28,
        None,
    )
    raw.pop("prompt_tokens_details")
    raw.update(prompt_cache_hit_tokens=4, prompt_cache_miss_tokens=16)
    assert measure("openai-chat", "deepseek", raw) == (
        NormalizedUsage(16, 4, None, None, None),
        28,
        None,
    )


def test_converse_counts():
    raw = dict(inputTokens=5, cacheReadInputTokens=7, cacheWriteInputTokens=3, outputTokens=11)
    assert measure("bedrock-converse", "bedrock", raw) == (
        NormalizedUsage(5, 7, 3, None, None),
        26,
        None,
    )
    raw.clear()
    assert measure("bedrock-converse", "bedrock", raw) == (
        NormalizedUsage(None, None, None, None, None),
        None,
        None,
    )


def test_partial_cache_counts():
    raw = {"input_tokens": 20, "input_tokens_details": {"cached_tokens": 6}}
    assert measure("openai-responses", "openrouter", raw)[0] == NormalizedUsage(
        14, 6, None, None, None
    )
    raw["input_tokens_details"] = {"cache_write_tokens": 3}
    assert measure("openai-responses", "openai", raw)[0] == NormalizedUsage(17, None, 3, None, None)
    assert measure("openai-chat", "kimi", {"prompt_tokens": 20})[0] == NormalizedUsage(
        20, None, None, None, None
    )
    assert measure("gemini-interactions", "google", {"total_input_tokens": 20})[
        0
    ] == NormalizedUsage(20, None, None, None, None)
