# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise provider stop fields through the registered model factories."""

import asyncio
import os
from unittest.mock import patch

import pytest

from hournull.models import RetryableError

from .test_setup import KEY, SETUPS, build


@pytest.mark.parametrize(
    "route,reason",
    [
        ("anthropic", "refusal"),
        ("anthropic", "refusal (cyber)"),
        ("anthropic", "max_tokens"),
        ("anthropic", "end_turn"),
        ("openai", "failed"),
        ("openai", "incomplete"),
        ("openai", "content_filter"),
        ("openai", "max_output_tokens"),
        ("openai", "refusal"),
        ("google", "failed"),
        ("google", "incomplete"),
        ("google", "requires_action"),
        ("deepseek", "length"),
        ("deepseek", "content_filter"),
        ("deepseek", "aborted"),
        ("deepseek", "insufficient_system_resource"),
        ("deepseek", "stop"),
        ("converse", "guardrail_intervened"),
        ("converse", "model_context_window_exceeded"),
        ("converse", "content_filtered"),
        ("converse", "tool_use"),
    ],
)
def test_ending(route, reason):
    env = dict(SETUPS[route][0])
    if route == "converse":
        env.update(AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true")
        reply = dict(stopReason=reason, usage={}, output={"message": {"content": []}})
    elif route == "anthropic":
        kind, _, category = reason.rstrip(")").partition(" (")
        details = {"type": "refusal", "category": category or None} if kind == "refusal" else None
        reply = dict(stop_reason=kind, stop_details=details, content=[])
    elif route == "openai":
        reply = dict(status=reason, output=[])
        if reason in ("content_filter", "max_output_tokens"):
            reply.update(status="incomplete", incomplete_details={"reason": reason})
        if reason == "refusal":
            reply.update(
                status="completed",
                output=[dict(type="message", content=[dict(type="refusal", refusal="Declined.")])],
            )
    elif route == "google":
        reply = dict(status=reason, steps=[])
    else:
        reply = dict(choices=[dict(finish_reason=reason, message={"content": ""})])
    with patch.dict(os.environ, env, clear=True):
        adapter = build(route)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        with patch.object(getattr(adapter, "connection", adapter), "send", return_value=reply):
            if reason == "insufficient_system_resource":
                with pytest.raises(RetryableError, match=reason):
                    asyncio.run(adapter.turn(conv))
                return
            turn = asyncio.run(adapter.turn(conv))
        assert turn.stopped == (
            None if reason in ("stop", "end_turn", "tool_use", "requires_action") else reason
        )
        if route == "openai" and reason == "refusal":
            assert turn.text == "Declined."


def test_empty_converse_reply():
    env = dict(
        SETUPS["converse"][0], AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true"
    )
    reply = dict(
        stopReason="end_turn", usage={}, output={"message": {"role": "assistant", "content": []}}
    )
    with patch.dict(os.environ, env, clear=True):
        adapter = build("converse")
        conv = adapter.new_conversation("system", [])
        with patch.object(adapter, "send", return_value=reply) as send:
            for prompt in ("first", "next"):
                adapter.add_question(conv, prompt)
                asyncio.run(adapter.turn(conv))
            assert send.call_args.args[0]["messages"] == [
                {"role": "user", "content": [{"text": "first"}, {"text": "next"}]}
            ]
