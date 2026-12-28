# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Account for non-overlapping token counts reported by the provider."""

import json
from collections.abc import Sequence
from dataclasses import fields
from decimal import Decimal, localcontext
from typing import Any

from . import Cost, NormalizedUsage, Object, Turn

type Counts = tuple[NormalizedUsage, int | None, Cost | None]


class _Number(str):
    """A JSON number kept as its original text, so that no digit is lost."""


def decode_reply(body: bytes | str) -> Object:
    """Return the decoded JSON of a reply, with exact decimal numbers in its usage.

    Raise ValueError if the body is not JSON.
    """
    reply: Object = json.loads(body)
    if isinstance(reply, dict) and reply.get("usage"):
        # The conversation keeps ordinary JSON numbers. Only usage needs exact decimals.
        reply["usage"] = json.loads(body, parse_float=_Number)["usage"]
    return reply


def plain_usage(value: Any) -> Any:
    """Return the usage with ordinary JSON numbers.

    A number that a float would change becomes text.
    """
    if isinstance(value, dict):
        return {k: plain_usage(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain_usage(v) for v in value]
    if isinstance(value, _Number):
        number = float(value)
        return number if Decimal(str(number)) == Decimal(value) else str(value)
    if type(value) is int:
        try:
            if float(value) != value:
                return str(value)
        except OverflowError:
            return str(value)
    return value


def _count(data: Object, key: str) -> int | None:
    value = data.get(key)
    return value if type(value) is int else None


def _sum(*counts: int | None) -> int | None:
    if not counts or None in counts:
        return None
    return sum(n for n in counts if n is not None)


def _subtract(total: int | None, *parts: int | None) -> int | None:
    subset = _sum(*parts)
    return None if total is None or subset is None else total - subset


def _cost(provider: str, raw: Object) -> Cost | None:
    if provider == "xai" and (ticks := _count(raw, "cost_in_usd_ticks")) is not None:
        return Cost(Decimal(f"{ticks}e-10"), "USD")
    if provider == "openrouter" and type(raw.get("cost")) in (int, float, Decimal, _Number):
        return Cost(Decimal(str(raw["cost"])), "OpenRouter credits")
    return None


def measure(family: str, provider: str, raw: Object) -> Counts:
    """Return the token counts, their total and the cost from a provider's usage object.

    family names the API. A missing count is None. Bedrock needs both cache counts to calculate
    a missing total. Raise ValueError if the family is unknown.
    """
    inputs = _count(raw, "input_tokens")
    outputs = _count(raw, "output_tokens")
    details = raw.get("output_tokens_details") or {}
    total = _count(raw, "total_tokens")
    if family == "gemini-interactions":
        inputs = _count(raw, "total_input_tokens")
        read = _count(raw, "total_cached_tokens")
        outputs = _count(raw, "total_output_tokens")
        reasoning = _count(raw, "total_thought_tokens")
        if total is None:
            total = _sum(inputs, outputs, reasoning)
        return (
            NormalizedUsage(_subtract(inputs, read or 0), read, None, outputs, reasoning),
            total,
            None,
        )
    if family == "bedrock-converse":
        inputs = _count(raw, "inputTokens")
        read = _count(raw, "cacheReadInputTokens")
        write = _count(raw, "cacheWriteInputTokens")
        total = _count(raw, "totalTokens")
        if total is None:
            total = _sum(inputs, read, write, _count(raw, "outputTokens"))
        return NormalizedUsage(inputs, read, write, None, None), total, None
    if family == "anthropic-messages":
        read = _count(raw, "cache_read_input_tokens")
        write = _count(raw, "cache_creation_input_tokens")
        reasoning = _count(details, "thinking_tokens")
        uncached = inputs
        if total is None:
            total = _sum(inputs, read or 0, write or 0, outputs)
    elif family in ("openai-responses", "openai-chat"):
        chat = family == "openai-chat"
        if chat:
            inputs = _count(raw, "prompt_tokens")
            outputs = _count(raw, "completion_tokens")
            details = raw.get("completion_tokens_details") or {}
        cache = raw.get("prompt_tokens_details" if chat else "input_tokens_details") or {}
        read = _count(cache, "cached_tokens")
        write = _count(cache, "cache_write_tokens")
        uncached = _subtract(inputs, read or 0, write or 0)
        if provider == "deepseek":
            read = (
                _count(raw, "prompt_cache_hit_tokens") if "prompt_cache_hit_tokens" in raw else read
            )
            uncached = _count(raw, "prompt_cache_miss_tokens")
            if uncached is None:
                uncached = _subtract(inputs, read or 0, write or 0)
        reasoning = _count(details, "reasoning_tokens")
        if total is None:
            total = _sum(inputs, outputs)
    else:
        raise ValueError(
            f"Unknown API family {family!r}. Use the family of an entry in providers.toml."
        )
    visible = _subtract(outputs, reasoning)
    usage = NormalizedUsage(uncached, read, write, visible, reasoning)
    return usage, total, _cost(provider, raw)


def aggregate(turns: Sequence[Turn]) -> Counts:
    """Return the summed token counts, total and cost of several turns.

    A sum is None if a turn lacks the value, and the cost also if the currencies differ.
    """
    usage = NormalizedUsage(
        *(_sum(*(getattr(t.usage, f.name) for t in turns)) for f in fields(NormalizedUsage))
    )
    costs = [t.cost for t in turns if t.cost is not None]
    cost = None
    if costs and len(costs) == len(turns) and len({c.currency for c in costs}) == 1:
        amounts = [c.amount for c in costs]
        # Align the finest fractional place and allow for carries from every addend.
        places = max(0, *(-int(a.as_tuple().exponent) for a in amounts))
        digits = max(0, *(a.adjusted() + 1 for a in amounts))
        with localcontext() as context:
            context.prec = digits + places + len(str(len(amounts)))
            cost = Cost(sum(amounts, Decimal(0)), costs[0].currency)
    return usage, _sum(*(t.token_total for t in turns)), cost
