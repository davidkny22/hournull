# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Converse requests with signed messages and opaque reasoning blocks."""

import asyncio
from collections.abc import Callable, Mapping
from concurrent.futures import Future
from contextvars import ContextVar
from copy import deepcopy
from threading import Event
from typing import Any

import httpx2
from botocore.awsrequest import AWSResponse  # type: ignore[import-untyped]
from botocore.config import Config  # type: ignore[import-untyped]
from botocore.exceptions import ClientError  # type: ignore[import-untyped]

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
from .connection import _escaped, _reason, hostname, report_errors, settings
from .login import aws_login
from .messages import _aws_region
from .status import embedded_error, embedded_failure, failure
from .usage import decode_reply, measure, plain_usage

_transport: ContextVar[Callable[..., AWSResponse]] = ContextVar("transport")


def _send(**kwargs: Any) -> AWSResponse:
    return _transport.get()(**kwargs)


class Payload:
    """The body of a response in the form that botocore reads."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def stream(self) -> list[bytes]:
        """Return the whole body as one chunk."""
        return [self.data]


class Converse:
    """Connects to a model through the Amazon Bedrock Converse API."""

    family = "bedrock-converse"
    provider_storage = "no setting"

    def __init__(self, provider: str, model: str, params: Object) -> None:
        route = settings(self.family, provider, params)
        self.provider = provider
        self.model = model
        self.params = deepcopy(params)
        region = _aws_region()
        session = aws_login()
        try:
            self.client = session.client(
                "bedrock-runtime",
                region_name=region,
                config=Config(retries={"total_max_attempts": 1}),
            )
        except Exception as exc:
            raise ValueError(
                f"Could not create the AWS client ({type(exc).__name__}). "
                "Check the AWS profile and AWS_REGION."
            ) from None
        self.client.meta.events.register("before-send.bedrock-runtime.Converse", _send)
        self.endpoint = hostname(route, self.client.meta.endpoint_url)

    def new_conversation(self, system: str, tools: list[ToolSpec]) -> Conversation:
        """Return an empty conversation with this system prompt and these tools."""
        return Conversation(system, deepcopy(tools))

    def add_question(self, conv: Conversation, text: str) -> None:
        """Add the user's text to the conversation."""
        if conv.history and conv.history[-1]["role"] == "user":
            conv.history[-1]["content"].append({"text": text})
        else:
            conv.history.append({"role": "user", "content": [{"text": text}]})

    def add_tool_results(self, conv: Conversation, results: list[ToolResult]) -> None:
        """Add the results of the model's last tool calls to the conversation."""
        blocks = [
            {
                "toolResult": {
                    "toolUseId": r.id,
                    "content": [{"text": r.text}],
                    "status": "error" if r.is_error else "success",
                }
            }
            for r in results
        ]
        conv.history.append({"role": "user", "content": blocks})

    async def send(self, body: Object) -> Object:
        """Send one request and return the decoded reply.

        Raise RetryableError for a rate limit, an outage or a failed connection, ProviderRefusal if
        the login, the model or the account is refused, and ProviderError for any other rejection.
        """
        # Let boto3 serialize, sign and parse. An async transport lets the
        # caller close the socket when a question reaches its deadline.
        loop = asyncio.get_running_loop()
        stopped = Event()
        pending: list[Future[AWSResponse]] = []
        responses: list[httpx2.Response] = []

        async def transmit(request: Any) -> AWSResponse:
            async with httpx2.AsyncClient(timeout=None) as client:
                response = await client.request(
                    request.method,
                    request.url,
                    headers=list(request.headers.items()),
                    content=request.body,
                )
            responses.append(response)
            return AWSResponse(
                request.url, response.status_code, response.headers, Payload(response.content)
            )

        def forward(request: Any, **kwargs: Any) -> AWSResponse:
            job = asyncio.run_coroutine_threadsafe(transmit(request), loop)
            pending.append(job)
            if stopped.is_set():
                job.cancel()
            return job.result()

        token = _transport.set(forward)
        try:
            reply: Object = await asyncio.to_thread(self.client.converse, **_escaped(body))
            response = responses[-1]
            data = decode_reply(response.content)
            if data.get("error"):
                status, message = embedded_error(data)
                raise embedded_failure(
                    status, _reason(message, response, self.client), response.headers, data
                )
            reply["usage"] = data.get("usage") or {}
            return reply
        except ClientError as exc:
            response = responses[-1]
            status = response.status_code
            try:
                details = response.json()
            except ValueError:
                details = {}
            raise failure(
                status,
                _reason(exc.response["Error"]["Message"], response, self.client),
                response.headers,
                details,
            ) from None
        except httpx2.TransportError:
            raise RetryableError(
                f"The connection to {self.endpoint} failed. "
                "Check the network and the address of the provider."
            ) from None
        finally:
            _transport.reset(token)
            stopped.set()
            for job in pending:
                job.cancel()

    @report_errors
    async def turn(self, conv: Conversation) -> Turn:
        """Send the conversation, add the reply to its history and return the reply.

        Raise RetryableError for a rate limit or an outage, ProviderRefusal if the login, the model
        or the account is refused, and ProviderError for any other failure.
        """
        body = dict(
            self.params, modelId=self.model, messages=conv.history, system=[{"text": conv.system}]
        )
        if conv.tools:
            body["toolConfig"] = {
                "tools": [
                    {
                        "toolSpec": {
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": {"json": t.input_schema},
                        }
                    }
                    for t in conv.tools
                ]
            }
        reply = await self.send(body)
        message = reply["output"]["message"]
        blocks = message["content"]
        calls = [
            ToolCall.from_input(t["toolUseId"], t["name"], t.get("input"))
            for b in blocks
            if (t := b.get("toolUse"))
        ]
        text = "".join(b["text"] for b in blocks if "text" in b)
        raw = reply["usage"]
        turn = Turn(text, calls, plain_usage(raw), *measure(self.family, self.provider, raw))
        reason = reply.get("stopReason")
        if reason not in ("end_turn", "tool_use", "stop_sequence"):
            turn.stopped = reason
        if blocks:
            conv.history.append(message)
        return turn


def factory(
    table: Mapping[str, object], *, provider: str, model: str, params: Object
) -> ModelAdapter:
    """Return a connection to a model through the Amazon Bedrock Converse API.

    Raise ValueError if the provider, a parameter or the login cannot be used.
    """
    return Converse(provider, model, params)
