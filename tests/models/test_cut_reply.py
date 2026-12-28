# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check how the next request closes calls from a truncated reply."""

import asyncio
import json
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx2
import pytest

from hournull.bench.reference import Attempt, ask
from hournull.models import ToolSpec

from .test_replay import EXAMPLES, IDS, examples
from .test_setup import KEY, SETUPS, build
from .test_status import routes
from .test_wire import CALLS


def replies(route):
    """Return the tool name, the call IDs, a reply cut short and a complete reply."""
    if route in CALLS:
        case = CALLS[route]
        if route == "anthropic":
            first = dict(content=case["output"], stop_reason="max_tokens")
            last = dict(content=[dict(type="text", text="done")], stop_reason="end_turn")
        else:
            first = dict(
                output=case["output"],
                status="incomplete",
                incomplete_details={"reason": "max_output_tokens"},
            )
            last = dict(
                status="completed",
                output=[dict(type="message", content=[dict(type="output_text", text="done")])],
            )
        return case["name"], case["ids"], first, last
    case = EXAMPLES[route]
    first, last, usage, _ = examples(route, case, False)
    if route == "google":
        first["status"] = "incomplete"
    elif route == "converse":
        first["stopReason"] = "max_tokens"
    else:
        first["choices"][0]["finish_reason"] = "length"
    return case["name"], IDS, dict(first, usage=usage), dict(last, usage=usage)


def check_results(route, body, name, ids):
    """Check that the request gives an error result to every call of the cut reply."""
    history = body.get("input", body.get("messages"))
    if route == "anthropic":
        results = history[-1]["content"][:-1]
        assert results == [
            dict(type="tool_result", tool_use_id=i, content="reply cut short", is_error=True)
            for i in ids
        ]
    elif route == "openai":
        assert history[-3:-1] == [
            dict(type="function_call_output", call_id=i, output="reply cut short") for i in ids
        ]
    elif route == "google":
        assert history[-3:-1] == [
            dict(
                type="function_result",
                call_id=i,
                name=name,
                result="reply cut short",
                is_error=True,
            )
            for i in ids
        ]
    elif route == "converse":
        assert history[-1]["content"][:-1] == [
            {
                "toolResult": {
                    "toolUseId": i,
                    "status": "error",
                    "content": [{"text": "reply cut short"}],
                }
            }
            for i in ids
        ]
    else:
        assert history[-3:-1] == [
            dict(role="tool", tool_call_id=i, content="reply cut short") for i in ids
        ]
    for call_id in ids:
        assert json.dumps(history).count(json.dumps(call_id)) == 2


@pytest.mark.parametrize("route", routes())
def test_cut_reply(route):
    name, ids, first, last = replies(route)
    env = dict(SETUPS[route][0])
    if route == "converse":
        env.update(AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true")
    sent = []

    async def send(client, request, **kwargs):
        sent.append(json.loads(request.content))
        return httpx2.Response(200, request=request, json=first if len(sent) == 1 else last)

    async def exchange():
        adapter = build(route)
        conv = adapter.new_conversation(
            "system", [ToolSpec(name, "Read a value.", {"type": "object"})]
        )
        invoke = AsyncMock()
        for wording in ("First", "Next"):
            run = Attempt()
            await ask(
                adapter,
                conv,
                SimpleNamespace(wording=wording, answer_type="count"),
                invoke,
                10,
                run,
            )
        invoke.assert_not_awaited()
        assert run.final == "done"

    with patch.dict(os.environ, env, clear=True), patch.object(httpx2.AsyncClient, "send", send):
        asyncio.run(asyncio.wait_for(exchange(), 30))
    assert len(sent) == 2
    check_results(route, sent[1], name, ids)
