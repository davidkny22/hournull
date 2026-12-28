# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Chat Completions with the complete assistant message kept for replay."""

import json
from collections.abc import Mapping
from copy import deepcopy

import openai

from . import (
    Conversation,
    ModelAdapter,
    Object,
    ProviderError,
    RetryableError,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
)
from .connection import Connection, address, report_errors, settings
from .usage import measure, plain_usage


class Chat:
    """Connects to a model through the Chat Completions API."""

    family = "openai-chat"
    provider_storage = "no setting"

    def __init__(self, provider: str, model: str, params: Object) -> None:
        route = settings(self.family, provider, params)
        self.provider = provider
        self.model = model
        self.params = deepcopy(params)
        self.connection = Connection(route, openai.AsyncOpenAI, base_url=address(route))
        self.endpoint = self.connection.endpoint

    def new_conversation(self, system: str, tools: list[ToolSpec]) -> Conversation:
        """Return an empty conversation with this system prompt and these tools."""
        return Conversation(system, deepcopy(tools))

    def add_question(self, conv: Conversation, text: str) -> None:
        """Add the user's text to the conversation."""
        conv.history.append({"role": "user", "content": text})

    def add_tool_results(self, conv: Conversation, results: list[ToolResult]) -> None:
        """Add the results of the model's last tool calls to the conversation."""
        conv.history.extend(
            {"role": "tool", "tool_call_id": r.id, "content": r.text} for r in results
        )

    @report_errors
    async def turn(self, conv: Conversation) -> Turn:
        """Send the conversation, add the reply to its history and return the reply.

        Raise RetryableError for a rate limit or an outage, ProviderRefusal if the login, the model
        or the account is refused, and ProviderError for any other failure.
        """
        messages = [{"role": "system", "content": conv.system}, *conv.history]
        body = dict(self.params, model=self.model, messages=messages)
        if conv.tools:
            body["tools"] = [
                dict(
                    type="function",
                    function=dict(
                        name=t.name, description=t.description, parameters=t.input_schema
                    ),
                )
                for t in conv.tools
            ]
        reply = await self.connection.send("/chat/completions", body)
        choice = reply["choices"][0]
        reason = choice.get("finish_reason")
        if reason in ("insufficient_system_resource", "network_error"):
            raise RetryableError(
                f"The provider stopped before it finished the reply ({reason!a}). Try again later."
            )
        message = choice["message"]
        calls = []
        for item in message.get("tool_calls") or []:
            if not item.get("id"):
                raise ProviderError("The provider returned an invalid tool call.")
            function = item["function"]
            arguments = function.get("arguments")
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except (ValueError, RecursionError):
                    arguments = None
            calls.append(ToolCall.from_input(item["id"], function["name"], arguments))
        text = message.get("content") or ""
        if isinstance(text, list):
            text = "".join(c["text"] for c in text if c["type"] == "text")
        raw = reply.get("usage") or {}
        turn = Turn(text, calls, plain_usage(raw), *measure(self.family, self.provider, raw))
        if message.get("refusal"):
            turn.stopped = "refusal"
            turn.text += message["refusal"]
        elif reason not in ("stop", "tool_calls", "function_call"):
            turn.stopped = reason
        conv.history.append(message)
        return turn


def factory(
    table: Mapping[str, object], *, provider: str, model: str, params: Object
) -> ModelAdapter:
    """Return a connection to a model through the Chat Completions API.

    Raise ValueError if the provider, a parameter or the login cannot be used.
    """
    return Chat(provider, model, params)
