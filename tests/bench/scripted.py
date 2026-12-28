# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""A local adapter with observable conversation history."""

import asyncio
import json
import os
from pathlib import Path

from hournull.models import (
    Conversation,
    NormalizedUsage,
    ProviderError,
    ProviderRefusal,
    RetryableError,
    ToolCall,
    Turn,
)


class Scripted:
    """A model connection that chooses replies from the prompt and conversation history."""

    family = "scripted"
    endpoint = "localhost"
    provider_storage = "no setting"

    def __init__(self, table, *, provider, model, params):
        self.params = params
        self.model = model
        self.failures = 0
        self.secret = os.environ.get("SCRIPT_PRIVATE")

    def new_conversation(self, system, tools):
        return Conversation(system, tools)

    def add_question(self, conv, text):
        conv.history.append({"question": text})

    def add_tool_results(self, conv, results):
        conv.history.append({"results": [r.text for r in results]})

    async def turn(self, conv):
        with Path("requests").open("a") as stream:
            print(json.dumps([conv.system, conv.history]), file=stream)
        last = conv.history[-1]
        prompt = last.get("question", "")
        if prompt.startswith("Hold") and os.environ.get("HOLD_TURN"):
            Path("pid").write_text(str(os.getpid()))
            Path("waiting").touch()
            await asyncio.sleep(120)
        calls = []
        if prompt.startswith("Denied") and not Path("resolved").exists():
            raise ProviderRefusal("The provider refused the login (HTTP 401).")
        if prompt.startswith("SDK bug"):
            from hournull.models.connection import report_errors

            @report_errors
            async def broken():
                raise LookupError("The SDK could not decode a turn.")

            await broken()
        if prompt.startswith("Bug"):
            raise RuntimeError("The adapter failed to parse a turn.")
        if prompt.startswith("Private"):
            raise RuntimeError(f"Authorization: {self.secret} {conv.history}")
        if prompt.startswith("Interrupt"):
            import signal

            signal.raise_signal(signal.SIGINT)
            await asyncio.sleep(0)
        if prompt.startswith("Delay"):
            await asyncio.sleep(2)
        if prompt.startswith("Pause"):
            await asyncio.sleep(0.5)
        if prompt.startswith("Reject"):
            raise ProviderError("The context is full.")
        if prompt.startswith("Fail") or (prompt.startswith("Retry") and self.failures < 2):
            self.failures += 1
            conv.history.append({"discard": "outage"})
            raise RetryableError("Outage.", retry_after={"test": 0, "hint": 37}.get(self.model))
        if prompt.startswith("Inspect"):
            assert "sql" in {tool.name for tool in conv.tools}
            calls = [
                ToolCall("events", "search_events", {}),
                ToolCall(
                    "query",
                    "sql",
                    {
                        "query": "SELECT count(*) AS n FROM events "
                        "WHERE dataset BETWEEN 'hz-canary' AND 'hz-canary'"
                    },
                ),
            ]
        if prompt.startswith("Read") and conv.tools:
            calls = [ToolCall("a", "search_events", {}), ToolCall.from_input("b", "bad", [])]
        text = "" if calls else '```answer\n{"type":"count","value":1}\n```'
        conv.history.append({"text": text})
        return Turn(text, calls, {"total": 5}, NormalizedUsage(3, 0, 0, 2, None), 5, None)
