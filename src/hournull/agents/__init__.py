# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run an agent through its own command-line interface."""

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from hournull.models import NormalizedUsage, Object


@dataclass
class OutsideConfig:
    """The version and the command-line flags of an agent, as results.json records them."""

    cli_version: str
    flags: list[str]


@dataclass
class OutsideResult:
    """What an agent returned for one question.

    session is the id with which the agent can resume. tools lists what the agent says it offered to
    the model. None marks a value that the agent did not report.
    """

    final_text: str
    session: str | None
    transcript_path: Path
    tools: list[str]
    tool_calls: int | None
    tool_results: list[str] | None
    usage_raw: Object | None
    usage: NormalizedUsage | None
    token_total: int | None


class OutsideAgent(Protocol):
    """An agent that hournull runs through the agent's own command line."""

    name: str

    def describe(self, model: str) -> OutsideConfig:
        """Return the version and the flags of the agent. Raise ValueError if it cannot run."""

    async def ask(
        self, prompt: str, model: str, mcp_config: Path, deadline: float, session: str | None
    ) -> OutsideResult:
        """Ask one question and return the answer.

        mcp_config is a file that names the server. Compare deadline with time.monotonic(). session
        is the id to resume, or None. Raise RetryableError, ProviderRefusal or ProviderError from
        hournull.models if the provider fails.
        """
