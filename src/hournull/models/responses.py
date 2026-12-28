# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Stateless Responses requests and replay."""

import json
from collections.abc import Mapping
from copy import deepcopy

import openai

from . import (
    Conversation,
    ModelAdapter,
    Object,
    ProviderError,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
)
from .connection import Connection, address, report_errors, settings
from .usage import measure, plain_usage


class Responses:
    """Connects to a model through the Responses API."""

    family = "openai-responses"

    def __init__(self, provider: str, model: str, params: Object) -> None:
        route = settings(self.family, provider, params)
        self.provider = provider
        self.model = model
        self.params = deepcopy(params)
        self.provider_storage = "no setting"
        if route.get("storage"):
            self.provider_storage = "off"
            self.params["store"] = False
        if route.get("encrypted"):
            self.params["include"] = ["reasoning.encrypted_content"]
        if provider == "openrouter":
            if model.endswith(":online"):
                raise ValueError(
                    "The suffix :online lets the model search the web. Remove it from --model."
                )
            self.params["plugins"] = [{"id": name, "enabled": False} for name in route["plugins"]]
        base = address(route)
        if provider == "azure":
            base = base.removesuffix("/v1")
            if not base.endswith("/openai"):
                base += "/openai"
            base += "/v1"
        self.connection = Connection(route, openai.AsyncOpenAI, base_url=base)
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
            {"type": "function_call_output", "call_id": r.id, "output": r.text} for r in results
        )

    @report_errors
    async def turn(self, conv: Conversation) -> Turn:
        """Send the conversation, add the reply to its history and return the reply.

        Raise RetryableError for a rate limit or an outage, ProviderRefusal if the login, the model
        or the account is refused, and ProviderError for any other failure.
        """
        tools = [
            {
                "type": "function",
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            }
            for t in conv.tools
        ]
        body = dict(self.params, model=self.model, instructions=conv.system, input=conv.history)
        if tools:
            body["tools"] = tools
        reply = await self.connection.send("/responses", body)
        status = reply.get("status")
        reason = None if status == "completed" else status
        if status == "incomplete":
            reason = (reply.get("incomplete_details") or {}).get("reason") or status
        output = reply.get("output") or []
        calls = []
        text: list[str] = []
        for item in output:
            if item["type"] == "function_call":
                try:
                    arguments = json.loads(item.get("arguments"))
                except (ValueError, TypeError, RecursionError):
                    arguments = None
                if not item.get("call_id"):
                    raise ProviderError("The provider returned an invalid tool call.")
                calls.append(ToolCall.from_input(item["call_id"], item["name"], arguments))
            elif item["type"] == "message":
                for block in item["content"]:
                    if block["type"] == "output_text":
                        text.append(block["text"])
                    elif block["type"] == "refusal":
                        reason = "refusal"
                        text.append(block["refusal"])
        raw = reply.get("usage") or {}
        turn = Turn(
            "".join(text), calls, plain_usage(raw), *measure(self.family, self.provider, raw)
        )
        turn.stopped = reason
        conv.history.extend(output)
        return turn


def factory(
    table: Mapping[str, object], *, provider: str, model: str, params: Object
) -> ModelAdapter:
    """Return a connection to a model through the Responses API.

    Raise ValueError if the provider, a parameter or the login cannot be used.
    """
    return Responses(provider, model, params)
