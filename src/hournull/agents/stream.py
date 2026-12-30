# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep only the conversation and measurements from an agent stream."""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from hournull.models import NormalizedUsage, Object, ProviderError, RetryableError

from . import OutsideResult
from .failures import OUTAGE, refusal, status_code


class AgentFailure(Exception):
    """A run that did not end normally.

    result holds what the agent returned, and cause is the error behind the failure.
    """

    def __init__(self, result: OutsideResult, cause: Exception):
        self.result = result
        self.cause = cause


class AgentTimeout(AgentFailure, TimeoutError):
    """The deadline interrupted the agent. result.session names the session to resume, if any."""


class IsolationError(Exception):
    """The agent's program ended early, changed its model or version, was set up wrongly, or used
    or offered something other than the given server.
    """


def events(raw: bytes) -> list[Object]:
    """Return the JSON objects with a type from the agent's output. Skip every other line."""
    rows: list[Object] = []
    lines = raw.splitlines()
    for line in lines:
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict) and "type" in obj:
            rows.append(obj)
    return rows


def check_id(value: str) -> str:
    """Return a session id that is safe to pass on the command line.

    Raise IsolationError unless it holds only letters, digits, hyphens and underscores, with a
    letter or digit first.
    """
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_-]*", value):
        raise IsolationError(
            "The agent returned an invalid session id. Start it with an ASCII letter or digit. "
            "Use only ASCII letters, digits, hyphens and underscores."
        )
    return value


def server_settings(path: Path) -> Object:
    """Return the settings of the hournull server from an MCP file.

    Raise IsolationError if the file holds anything else.
    """
    config = json.loads(path.read_bytes())
    if set(config) != {"mcpServers"} or set(config["mcpServers"]) != {"hournull"}:
        raise IsolationError(
            f"{path} does not name hournull as its only MCP server. "
            "Keep one entry, hournull, under mcpServers and nothing else."
        )
    return cast(Object, config["mcpServers"]["hournull"])


@dataclass
class Stream:
    """What one run of an agent has said, called and used so far.

    failed marks a problem with the server, tools or session. changed holds the first change of
    model or version. failure holds a provider error.
    """

    session: str | None
    tools: list[str] = field(default_factory=list)
    calls: list[str | None] = field(default_factory=list)
    pending: dict[str, tuple[int, str]] = field(default_factory=dict)
    messages: list[Object] = field(default_factory=list)
    final: str = ""
    raw: Object | None = None
    usage: NormalizedUsage | None = None
    total: int | None = None
    failed: bool = False
    complete: bool = False
    failure: Exception | None = None

    changed: IsolationError | None = None

    def switch(self, original: str, replacement: str) -> None:
        """Record that the agent changed its model or version. Keep only the first change."""
        if not self.changed:
            self.changed = IsolationError(
                f"The agent switched from {original!a} to {replacement!a}. "
                "Keep one model and one version of the agent for the whole run."
            )

    def identify(self, value: str) -> None:
        """Record the session id. Mark the run as failed if it differs from the earlier one."""
        if self.session and self.session != value:
            self.failed = True
        self.session = check_id(value)

    def problem(self, message: str, status: int | None = None) -> None:
        """Record why the provider ended the request, from its message and HTTP status.

        Raise ProviderRefusal if the login, the model or the account is the reason. Otherwise set
        failure to a RetryableError for a rate limit or an outage, or to a ProviderError.
        """
        if status is None:
            status = status_code(message)
        # Codex reports an invalid request as the response body alone.
        if status is None and re.match(r"Invalid prompt\b", message):
            status = 400
        if status is None and message.lstrip().startswith("{"):
            try:
                body = json.loads(message)
            except ValueError:
                pass
            else:
                if any(key in body for key in ("detail", "error", "message")):
                    status = 400
        refusal(message, status)
        if isinstance(self.failure, RetryableError):
            return
        if status == 429 or (status and 500 <= status < 600) or OUTAGE.search(message):
            self.failure = RetryableError(
                "The provider limited the request or is unavailable. "
                "If this goes on, look at the provider's status page."
            )
        elif re.search(r"\breason:\s*content_filter\b", message, re.I):
            self.failure = ProviderError("content_filter")
        elif status or "context" in message.lower():
            reason = f"HTTP {status}" if status else "The context window was exceeded."
            self.failure = ProviderError(reason)
        else:
            reason = "The provider ended the request."
            if "output token" in message.lower():
                reason = "The response exceeded the output token limit."
            self.failure = ProviderError(reason)

    def call(self, uid: str, name: str, args: object) -> None:
        """Record a call once while pending. Flag a different tool with the same pending id."""
        if uid in self.pending:
            if self.pending[uid][1] != name:
                self.failed = True
        else:
            self.pending[uid] = len(self.calls), name
            self.calls.append(None)
            self.messages.append({"role": "assistant", "id": uid, "tool": name, "arguments": args})

    def reply(self, uid: str, content: object, error: bool = False) -> None:
        """Record the result of a tool call. Mark the run as failed if no open call has the id."""
        pending = self.pending.pop(uid, None)
        if pending is None:
            self.failed = True
            return
        text = content if isinstance(content, str) else json.dumps(content)
        if isinstance(content, list):
            parts = [part["text"] for part in content if part.get("type") == "text"]
            evidence = "\n".join(parts)
        else:
            evidence = content if isinstance(content, str) else ""
        self.calls[pending[0]] = "" if error else evidence
        self.messages.append({"role": "tool", "id": uid, "text": text, "is_error": error})

    def finish(self, path: Path, code: int, expired: bool) -> OutsideResult:
        """Write the transcript to path and return the result of the run.

        Raise AgentTimeout if the deadline passed. Raise AgentFailure if the run left the given
        server, changed its model or version, met a provider error or ended early.
        """
        if expired:
            self.usage = self.total = None
            for uid in self.pending:
                self.messages.append(
                    {"role": "tool", "id": uid, "text": "time limit reached", "is_error": True}
                )
        path.write_text(json.dumps(self.messages, allow_nan=False), encoding="utf-8")
        values = [v for v in self.calls if v is not None]
        result = OutsideResult(
            self.final,
            self.session,
            path,
            self.tools,
            len(self.calls),
            values if len(values) == len(self.calls) else None,
            self.raw,
            self.usage,
            self.total,
        )
        if self.changed:
            raise AgentFailure(result, self.changed)
        if self.failed or any(m["tool"] not in self.tools for m in self.messages if "tool" in m):
            raise AgentFailure(
                result,
                IsolationError(
                    "The agent used or offered something other than the given server, "
                    "or its session or tool records were missing or inconsistent. "
                    "Check the session id and tool calls. "
                    "Turn off other tools, plugins and MCP servers."
                ),
            )
        if expired:
            raise AgentTimeout(result, TimeoutError())
        if self.failure:
            raise AgentFailure(result, self.failure)
        if code or not self.complete or not self.session or not self.tools:
            raise AgentFailure(
                result,
                IsolationError(
                    "The agent's program exited with an error or did not "
                    "confirm a session, tools and a completed turn. "
                    "Run it once by hand to see why."
                ),
            )
        return result
