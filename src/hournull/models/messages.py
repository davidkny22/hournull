# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Claude Messages requests and replay."""

import os
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict

import anthropic

from . import Conversation, ModelAdapter, Object, ToolCall, ToolResult, ToolSpec, Turn
from .connection import Connection, address, report_errors, required, settings
from .login import aws_login, google_login
from .usage import measure, plain_usage


def _aws_region() -> str:
    """Return the AWS region from the environment or the AWS profile.

    Raise ValueError if neither names one.
    """
    region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION")
    if not region:
        import boto3  # type: ignore[import-untyped]

        try:
            region = boto3.Session().region_name
        except Exception as exc:
            raise ValueError(
                f"Could not read the AWS profile ({type(exc).__name__}). "
                "Correct the profile or set AWS_REGION."
            ) from None
    if not region:
        raise ValueError("No AWS region is set. Set AWS_REGION or give the AWS profile a region.")
    return region


class Messages:
    """Connects to a model through the Claude Messages API."""

    family = "anthropic-messages"
    provider_storage = "no setting"

    def __init__(self, provider: str, model: str, params: Object) -> None:
        route = settings(self.family, provider, params)
        if "max_tokens" not in params or params["max_tokens"] is None:
            raise ValueError("The Messages API requires max_tokens. Add it to --model-params.")
        self.provider = provider
        self.model = model
        self.params = deepcopy(params)
        options: Object = {}
        values: dict[str, str] = {}
        client: object = anthropic.AsyncAnthropic
        runtime = False
        if provider == "bedrock":
            mantle = route["mantle_address"]
            runtime = not os.getenv(mantle)
            if runtime or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"):
                options["aws_region"] = values["region"] = _aws_region()
            if runtime:
                client = anthropic.AsyncAnthropicBedrock
            else:
                route["address"] = mantle
                client = anthropic.AsyncAnthropicBedrockMantle
        elif provider == "vertex":
            client = anthropic.AsyncAnthropicVertex
            values["region"] = required("CLOUD_ML_REGION")
            options.update(
                project_id=required("ANTHROPIC_VERTEX_PROJECT_ID"),
                region=values["region"],
            )
        elif provider == "foundry":
            client = anthropic.AsyncAnthropicFoundry
        if runtime:
            self.params.pop("cache_control", None)
            self.params.setdefault("anthropic_version", route["runtime_version"])
        else:
            self.params.setdefault("cache_control", {"type": "ephemeral"})
        if provider == "foundry" and not os.getenv(route["address"]):
            values["resource"] = required(route["resource"])
        base = address(route, **values)
        if provider == "bedrock":
            aws_login()
        if provider == "vertex":
            google_login()
            base += "/v1"
        self.connection = Connection(route, client, base_url=base, **options)
        self.endpoint = self.connection.endpoint

    def new_conversation(self, system: str, tools: list[ToolSpec]) -> Conversation:
        """Return an empty conversation with this system prompt and these tools."""
        return Conversation(system, deepcopy(tools))

    def add_question(self, conv: Conversation, text: str) -> None:
        """Add the user's text to the conversation."""
        if conv.history and conv.history[-1]["role"] == "user":
            content = conv.history[-1]["content"]
            if isinstance(content, str):
                content = [{"type": "text", "text": content}]
                conv.history[-1]["content"] = content
            content.append({"type": "text", "text": text})
        else:
            conv.history.append({"role": "user", "content": text})

    def add_tool_results(self, conv: Conversation, results: list[ToolResult]) -> None:
        """Add the results of the model's last tool calls to the conversation."""
        blocks = [
            {"type": "tool_result", "tool_use_id": r.id, "content": r.text, "is_error": r.is_error}
            for r in results
        ]
        conv.history.append({"role": "user", "content": blocks})

    @report_errors
    async def turn(self, conv: Conversation) -> Turn:
        """Send the conversation, add the reply to its history and return the reply.

        Raise RetryableError for a rate limit or an outage, ProviderRefusal if the login, the model
        or the account is refused, and ProviderError for any other failure.
        """
        body = dict(
            self.params,
            model=self.model,
            system=conv.system,
            messages=conv.history,
        )
        if conv.tools:
            body["tools"] = [asdict(tool) for tool in conv.tools]
        reply = await self.connection.send("/v1/messages", body)
        blocks = reply["content"]
        calls = [
            ToolCall.from_input(b["id"], b["name"], b.get("input"))
            for b in blocks
            if b["type"] == "tool_use"
        ]
        text = "".join(b["text"] for b in blocks if b["type"] == "text")
        raw = reply.get("usage") or {}
        turn = Turn(text, calls, plain_usage(raw), *measure(self.family, self.provider, raw))
        reason = reply.get("stop_reason")
        if reason == "refusal" and (category := (reply.get("stop_details") or {}).get("category")):
            reason += f" ({category})"
        if reason not in ("end_turn", "tool_use", "stop_sequence"):
            turn.stopped = reason
        if blocks:
            conv.history.append({"role": "assistant", "content": blocks})
        return turn


def factory(
    table: Mapping[str, object], *, provider: str, model: str, params: Object
) -> ModelAdapter:
    """Return a connection to a model through the Claude Messages API.

    Raise ValueError if the provider, a parameter or the login cannot be used.
    """
    return Messages(provider, model, params)
