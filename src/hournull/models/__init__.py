# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""The model interface used by the reference agent."""

import json
from copy import deepcopy
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Protocol, Self

type Object = dict[str, Any]


@dataclass
class ToolSpec:
    """A tool offered to the model. input_schema is the JSON Schema of its arguments."""

    name: str
    description: str
    input_schema: Object


@dataclass
class ToolCall:
    """A tool call from the model. If error is set, the call must not run."""

    id: str
    name: str
    arguments: Object | None
    error: str | None = None

    @classmethod
    def from_input(cls, call_id: str, name: str, arguments: object) -> Self:
        """Return the call. Set its error if the arguments are not a JSON object."""
        if not isinstance(arguments, dict):
            return cls(call_id, name, None, "Tool arguments must be a JSON object.")
        return cls(call_id, name, arguments)

    def __post_init__(self) -> None:
        if self.arguments is None:
            return
        try:
            json.dumps(self.arguments, allow_nan=False, ensure_ascii=False).encode()
            self.arguments = deepcopy(self.arguments)
        except UnicodeEncodeError:
            # Keep the original arguments for the transcript. The call must not run.
            self.arguments = deepcopy(self.arguments)
            self.error = "Tool arguments must be valid JSON."
        except (TypeError, ValueError, RecursionError):
            self.arguments = None
            self.error = "Tool arguments must be valid JSON."


@dataclass
class ToolResult:
    """The text that a tool returned for the call with this id."""

    id: str
    text: str
    is_error: bool = False


@dataclass
class Conversation:
    """The system prompt, the tools and the messages so far in the provider's own format."""

    system: str
    tools: list[ToolSpec]
    history: list[Object] = field(default_factory=list)

    def copy(self) -> Self:
        """Return an independent copy, from which a failed request can be tried again."""
        return deepcopy(self)

    def __copy__(self) -> Self:
        return self.copy()


@dataclass
class NormalizedUsage:
    """Token counts that do not overlap. None marks a count the provider did not report."""

    input_uncached: int | None
    input_cache_read: int | None
    input_cache_write: int | None
    output_visible: int | None
    output_reasoning: int | None


@dataclass
class Cost:
    """An amount in the currency that the provider states."""

    amount: Decimal
    currency: str


@dataclass
class Turn:
    """One reply of the model.

    usage_raw holds the provider's own counts. stopped says why the reply ended early, or is None.
    """

    text: str
    tool_calls: list[ToolCall]
    usage_raw: Object
    usage: NormalizedUsage
    token_total: int | None
    cost: Cost | None
    stopped: str | None = None


class ModelAdapter(Protocol):
    """A connection to one model of one provider."""

    family: str
    endpoint: str
    provider_storage: str
    params: Object

    def new_conversation(self, system: str, tools: list[ToolSpec]) -> Conversation:
        """Return an empty conversation with this system prompt and these tools."""

    def add_question(self, conv: Conversation, text: str) -> None:
        """Add the user's text to the conversation."""

    async def turn(self, conv: Conversation) -> Turn:
        """Send the conversation, add the reply to its history and return the reply.

        Raise RetryableError for a rate limit or an outage, ProviderRefusal if the login, the model
        or the account is refused, and ProviderError for any other failure.
        """

    def add_tool_results(self, conv: Conversation, results: list[ToolResult]) -> None:
        """Add the results of the model's last tool calls to the conversation."""


class ProviderError(Exception):
    """The provider rejected the request, or its reply could not be used.

    sdk_error holds the exception behind an unexpected failure, or None.
    """

    sdk_error: Exception | None = None


class ProviderRefusal(ProviderError):
    """The run cannot go on until the login, model, account or tools of the agent are fixed."""


class RetryableError(ProviderError):
    """The provider limited the request, had an outage or could not be reached.

    retry_after is the wait in seconds that the provider asked for, or None.
    """

    def __init__(self, message: str = "", *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after
