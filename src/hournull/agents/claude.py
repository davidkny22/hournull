# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run Claude Code with only the selected MCP server."""

import re
from collections.abc import Mapping
from pathlib import Path

from hournull.models import ProviderError, RetryableError
from hournull.models.usage import measure

from . import OutsideConfig, OutsideResult
from .failures import refusal
from .process import executable, launch, version
from .stream import Stream, check_id, events, server_settings

HELPERS: frozenset[str] = frozenset()


def flags(model: str, config: str) -> list[str]:
    """Return the arguments that run Claude Code with one MCP server and no built-in tools.

    config is the path of the file that names the server.
    """
    return [
        "-p",
        "--model",
        model,
        "--output-format",
        "stream-json",
        "--verbose",
        "--tools",
        "",
        "--strict-mcp-config",
        "--mcp-config",
        config,
        "--setting-sources",
        "",
        "--disable-slash-commands",
        "--no-chrome",
        "--permission-mode",
        "dontAsk",
        "--allowedTools",
        "mcp__hournull",
    ]


class Claude:
    """Runs Claude Code and reads the events it prints."""

    name = "claude-code"

    def describe(self, model: str) -> OutsideConfig:
        """Find Claude Code and return its version and flags. Call this before ask.

        Raise ValueError if claude is not on PATH or reports no version.
        """
        self.program = executable("claude")
        match = re.fullmatch(r"(\d+\.\d+\.\d+) \(Claude Code\)", version(self.program))
        if not match:
            raise ValueError(
                "The claude command on PATH did not report a Claude Code version. "
                "Run claude --version, and install Claude Code if another program answers."
            )
        self.version = match[1]
        self.models: dict[str, str] = {}
        return OutsideConfig(self.version, flags(model, "<run path>"))

    async def ask(
        self, prompt: str, model: str, mcp_config: Path, deadline: float, session: str | None
    ) -> OutsideResult:
        """Ask one question and return the answer, the tool results and the token counts.

        Raise AgentTimeout after the deadline, ProviderRefusal if the login, the model or the
        account is refused, IsolationError if the MCP file or session id is invalid or the
        program printed no event, and AgentFailure if the run fails after it starts.
        """
        server_settings(mcp_config)
        args = flags(model, str(mcp_config.resolve()))
        if session:
            args.extend(["--resume", check_id(session)])
        root = mcp_config.parent
        cwd = root / "empty"
        cwd.mkdir(exist_ok=True)
        raw, code, expired = await launch(
            [self.program, *args],
            cwd,
            prompt,
            deadline,
            {
                "CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK": "1",
                "CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK": "1",
                "MCP_DISCOVERY_CACHE": "0",
                "DISABLE_AUTOUPDATER": "1",
            },
            closing=("result",),
        )
        run = Stream(session)
        run.messages.append({"role": "user", "text": prompt})
        initial = self.models.get(session or "", model)
        rejected = False
        refusal_category = None
        for row in events(raw):
            kind = row["type"]
            if kind == "system" and row.get("subtype") == "init":
                run.identify(row["session_id"])
                initial = self.models.setdefault(row["session_id"], row.get("model") or initial)
                if (version_id := row.get("claude_code_version")) and version_id != self.version:
                    run.switch(self.version, version_id)
                run.tools.extend(row["tools"])
                servers = row["mcp_servers"]
                if (
                    len(servers) != 1
                    or servers[0]["name"] != "hournull"
                    or servers[0]["status"] != "connected"
                    or any(p.get("path") != "builtin" for p in row.get("plugins", []))
                    or any(
                        not t.startswith("mcp__hournull__") and t not in HELPERS for t in run.tools
                    )
                ):
                    run.failed = True
            elif kind == "system" and row.get("subtype") in {
                "model_refusal_fallback",
                "model_fallback",
                "model_consent_fallback",
            }:
                run.switch(
                    row.get("original_model", initial),
                    row.get("fallback_model") or row.get("to_model", "another model"),
                )
            elif kind in ("assistant", "user"):
                if kind == "assistant":
                    refusal_category = (row["message"].get("stop_details") or {}).get("category")
                if kind == "assistant" and not row.get("error"):
                    actual = row["message"].get("model")
                    # Claude Code writes some messages itself, under the name "<synthetic>".
                    if actual not in (None, "<synthetic>", initial):
                        run.switch(initial, actual)
                if kind == "assistant" and row.get("error"):
                    category = row["error"]
                    detail = " ".join(
                        b.get("text", "") for b in row["message"]["content"] if b["type"] == "text"
                    )
                    run.problem(category.replace("_", " ") + " " + detail)
                    continue
                for block in row["message"]["content"]:
                    if block["type"] == "tool_use":
                        run.call(block["id"], block["name"], block["input"])
                    elif block["type"] == "tool_result":
                        run.reply(
                            block["tool_use_id"],
                            block.get("content", []),
                            block.get("is_error", False),
                        )
                    elif block["type"] == "text":
                        run.messages.append({"role": kind, "text": block["text"]})
                        if kind == "assistant":
                            run.final = block["text"]
            elif kind == "result":
                run.complete = True
                if row.get("is_error"):
                    if rejected:
                        refusal("Plan usage limit")
                    diagnostic = " ".join([row.get("result") or "", *row.get("errors", [])])
                    if diagnostic or row.get("api_error_status") or not run.failure:
                        run.problem(diagnostic, row.get("api_error_status"))
                else:
                    run.final = row["result"]
                    run.messages.append({"role": "final", "text": run.final})
                stop = row.get("stop_reason")
                # An error result can repeat the stop reason of an earlier reply.
                if stop in (
                    "refusal",
                    "max_tokens",
                    "model_context_window_exceeded",
                ) and not isinstance(run.failure, RetryableError):
                    if stop == "refusal" and refusal_category:
                        stop += f" ({refusal_category})"
                    run.failure = ProviderError(stop)
                if row.get("session_id"):
                    run.identify(row["session_id"])
                if isinstance(row.get("usage"), dict):
                    run.raw = row["usage"]
                    run.usage, run.total, _ = measure(
                        "anthropic-messages", "anthropic", row["usage"]
                    )
            elif kind == "rate_limit_event":
                info = row["rate_limit_info"]
                if info.get("status") == "rejected" and info.get("rateLimitType") in {
                    "five_hour",
                    "seven_day",
                    "seven_day_opus",
                    "seven_day_sonnet",
                }:
                    rejected = True
        return run.finish(mcp_config.with_suffix(".transcript.json"), code, expired)


def factory(table: Mapping[str, object]) -> Claude:
    """Return the Claude Code agent. It has no settings of its own."""
    return Claude()
