# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Replay stateless Gemini interactions through the SDK's raw transport."""

import os
from collections.abc import Mapping
from copy import deepcopy

import httpx2
from google import genai
from google.genai import errors

from . import (
    Conversation,
    ModelAdapter,
    Object,
    RetryableError,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
)
from .connection import _escaped, address, hostname, report_errors, settings
from .status import embedded_error, embedded_failure, failure
from .usage import decode_reply, measure, plain_usage


class Interactions:
    """Connects to a model through the Gemini Interactions API."""

    family = "gemini-interactions"
    provider_storage = "off"

    def __init__(self, provider: str, model: str, params: Object) -> None:
        route = settings(self.family, provider, params)
        self.provider = provider
        self.model = model
        self.params = dict(deepcopy(params), store=False)
        cloud = provider == "google-cloud"
        self.options: Object = {"enterprise": cloud}
        region = os.getenv("GOOGLE_CLOUD_LOCATION") or "global"
        if cloud:
            from .login import google_login

            credentials, project = google_login()
            project = os.getenv("GOOGLE_CLOUD_PROJECT") or project
            if not project:
                raise ValueError("No Google Cloud project is set. Set GOOGLE_CLOUD_PROJECT.")
            self.options.update(credentials=credentials, project=project, location=region)
        else:
            key = os.getenv("GOOGLE_API_KEY") or os.getenv(route["key"])
            if not key:
                raise ValueError("No Gemini API key is set. Set GEMINI_API_KEY or GOOGLE_API_KEY.")
            self.options["api_key"] = key
        base = address(route, region=region)
        self.endpoint = hostname(route, base)
        self.options["http_options"] = dict(
            base_url=base, api_version=route["version"], retry_options={"attempts": 1}
        )

    def new_conversation(self, system: str, tools: list[ToolSpec]) -> Conversation:
        """Return an empty conversation with this system prompt and these tools."""
        return Conversation(system, deepcopy(tools))

    def add_question(self, conv: Conversation, text: str) -> None:
        """Add the user's text to the conversation."""
        conv.history.append({"type": "user_input", "content": [{"type": "text", "text": text}]})

    def add_tool_results(self, conv: Conversation, results: list[ToolResult]) -> None:
        """Add the results of the model's last tool calls to the conversation."""
        names = {s["id"]: s["name"] for s in conv.history if s["type"] == "function_call"}
        conv.history.extend(
            dict(
                type="function_result",
                call_id=r.id,
                name=names[r.id],
                result=r.text,
                is_error=r.is_error,
            )
            for r in results
        )

    async def send(self, body: Object) -> Object:
        """Send one request and return the decoded reply.

        Raise RetryableError for a rate limit, an outage or a failed connection, ProviderRefusal if
        the login, the model or the account is refused, and ProviderError for any other rejection.
        """
        try:
            with genai.Client(**self.options) as client:
                async with client.aio:
                    # Typed step conversion can lose fields unknown to this SDK.
                    response = await client._api_client.async_request(
                        "POST", "interactions", _escaped(body)
                    )
                    reply: Object = decode_reply(response.body or "")
        except errors.APIError as exc:
            headers = getattr(exc.response, "headers", {})
            reason = str(exc.message)
            token = self.options.get("api_key") or getattr(
                self.options.get("credentials"), "token", None
            )
            raise failure(
                exc.code,
                reason.replace(token, "[redacted]") if token else reason,
                headers,
                exc.details,
            ) from None
        except httpx2.TransportError:
            raise RetryableError(
                f"The connection to {self.endpoint} failed. "
                "Check the network and the address of the provider."
            ) from None
        if reply.get("error"):
            status, message = embedded_error(reply)
            token = self.options.get("api_key") or getattr(
                self.options.get("credentials"), "token", None
            )
            raise embedded_failure(
                status,
                message.replace(token, "[redacted]") if token else message,
                response.headers or {},
                reply,
            )
        return reply

    @report_errors
    async def turn(self, conv: Conversation) -> Turn:
        """Send the conversation, add the reply to its history and return the reply.

        Raise RetryableError for a rate limit or an outage, ProviderRefusal if the login, the model
        or the account is refused, and ProviderError for any other failure.
        """
        body = dict(
            self.params, model=self.model, system_instruction=conv.system, input=conv.history
        )
        if conv.tools:
            body["tools"] = [
                dict(
                    type="function",
                    name=t.name,
                    description=t.description,
                    parameters=t.input_schema,
                )
                for t in conv.tools
            ]
        reply = await self.send(body)
        steps = reply.get("steps") or []
        calls = [
            ToolCall.from_input(s["id"], s["name"], s.get("arguments"))
            for s in steps
            if s["type"] == "function_call"
        ]
        text = "".join(
            p["text"]
            for s in steps
            if s["type"] == "model_output"
            for p in s["content"]
            if p["type"] == "text"
        )
        raw = reply.get("usage") or {}
        turn = Turn(text, calls, plain_usage(raw), *measure(self.family, self.provider, raw))
        reason = reply.get("status")
        if reason not in ("completed", "requires_action"):
            turn.stopped = reason
        conv.history.extend(steps)
        return turn


def factory(
    table: Mapping[str, object], *, provider: str, model: str, params: Object
) -> ModelAdapter:
    """Return a connection to a model through the Gemini Interactions API.

    Raise ValueError if the provider, a parameter or the login cannot be used.
    """
    return Interactions(provider, model, params)
