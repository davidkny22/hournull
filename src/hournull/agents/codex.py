# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Limit Codex to a single MCP server and read its own tool inventory."""

import asyncio
import json
import os
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path

from hournull.models import Object
from hournull.shared_files import exists, retry_permission

from . import OutsideConfig, OutsideResult
from .process import executable, launch, version
from .rollout import account, inventory, records
from .stream import Stream, check_id, events, server_settings

# These tools of Codex itself reach only the configured MCP server.
HELPERS = frozenset(
    {
        "list_mcp_resources",
        "list_mcp_resource_templates",
        "read_mcp_resource",
    }
)

with Path(__file__).with_suffix(".toml").open("rb") as file:
    OPTIONS = tomllib.load(file)


def flags(model: str, session: str | None, cwd: str, catalog: str, server: Object) -> list[str]:
    """Return the arguments that run Codex with one MCP server, or that resume a session.

    cwd is the working folder, catalog the path of the model list and server the settings of the MCP
    server. Raise IsolationError if the session id is invalid.
    """
    args = ["exec"]
    if session:
        args.extend(["resume", check_id(session)])
    else:
        args.extend(["-s", "read-only", "-C", cwd])
    args.extend(
        ["--json", "--skip-git-repo-check", "--ignore-user-config", "--ignore-rules", "-m", model]
    )
    for feature in OPTIONS["disable"]:
        args.extend(["--disable", feature])
    settings = {**OPTIONS["settings"], "model_catalog_json": catalog}
    settings.update({"mcp_servers.hournull." + k: v for k, v in server.items()})
    for key, value in settings.items():
        if isinstance(value, dict):
            # Codex parses the value as TOML. Header names may contain dots.
            entries = [f"{json.dumps(k)}={json.dumps(v)}" for k, v in value.items()]
            encoded = "{" + ",".join(entries) + "}"
        else:
            encoded = json.dumps(value, ensure_ascii=False)
        args.extend(["-c", key + "=" + encoded])
    return [*args, "-"]


class Codex:
    """Runs Codex CLI and reads the events it prints and the session file it writes."""

    name = "codex"

    def describe(self, model: str) -> OutsideConfig:
        """Find Codex CLI, read its model list and return its version and flags.

        Call this before ask. Raise ValueError if codex is not on PATH, reports no version, does not
        list the model or finds instructions of its own in CODEX_HOME.
        """
        self.home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex").resolve()
        for name in ("AGENTS.md", "AGENTS.override.md"):
            path = self.home / name
            if exists(path) and path.stat().st_size:
                raise ValueError(
                    f"{path} contains instructions. Set CODEX_HOME to a dedicated folder "
                    "and run codex login there once."
                )
        self.program = executable("codex")
        match = re.fullmatch(r"codex-cli (\d+\.\d+\.\d+)", version(self.program))
        if not match:
            raise ValueError(
                "The codex command on PATH did not report a Codex CLI version. "
                "Run codex --version, and install Codex CLI if another program answers."
            )
        path = self.home / "models_cache.json"
        try:
            self.catalog = json.loads(retry_permission(path.read_bytes))
            models = self.catalog["models"]
            if (
                not isinstance(models, list)
                or not models
                or not all(
                    isinstance(entry, dict) and isinstance(entry.get("slug"), str)
                    for entry in models
                )
            ):
                raise ValueError
        except (FileNotFoundError, ValueError, TypeError, KeyError):
            raise ValueError(
                f"Cannot read the model list in {path}. "
                "Start codex once with this CODEX_HOME so it can fetch its model list."
            ) from None
        selected = [entry for entry in models if entry["slug"] == model]
        if len(selected) != 1:
            raise ValueError(
                f"{path} does not list exactly one model named {model!a}. "
                "Set --model to a slug in that file."
            )
        selected[0].update(
            tool_mode=None,
            apply_patch_tool_type=None,
            multi_agent_version=None,
            experimental_supported_tools=[],
            supports_search_tool=False,
        )
        self.version = match[1]
        self.models: dict[str, str] = {}
        self.previous: dict[str, Object | None] = {}
        placeholder = "<run path>"
        return OutsideConfig(
            match[1],
            flags(
                model,
                None,
                placeholder,
                placeholder,
                {},
            ),
        )

    async def ask(
        self, prompt: str, model: str, mcp_config: Path, deadline: float, session: str | None
    ) -> OutsideResult:
        """Ask one question and return the answer, the tool results and the token counts.

        Raise AgentTimeout after the deadline, ProviderRefusal if the login, the model or the
        account is refused, IsolationError if the MCP file or session id is invalid, the session
        has several files or the program printed no event, and AgentFailure if the run fails after
        it starts.
        """
        root = mcp_config.resolve().parent
        cwd = root / "empty"
        cwd.mkdir(exist_ok=True)
        catalog = root / "catalog.json"
        catalog.write_text(json.dumps(self.catalog), encoding="utf-8")
        server = server_settings(mcp_config)
        server.pop("type", None)
        environment = {}
        if headers := server.pop("headers", {}):
            server["env_http_headers"] = {name: variable(ref) for name, ref in headers.items()}
        if "env" in server:
            environment = {
                name: os.environ[variable(ref)] for name, ref in server.pop("env").items()
            }
            server["env_vars"] = list(environment)
        args = flags(model, session, str(cwd), str(catalog), server)
        raw, code, expired = await launch(
            [self.program, *args],
            cwd,
            prompt,
            deadline,
            environment,
            closing=("turn.completed", "turn.failed"),
        )
        run = Stream(session)
        run.messages.append({"role": "user", "text": prompt})
        thread = None
        started = False
        notice = None
        for row in events(raw):
            kind = row["type"]
            if kind == "thread.started":
                run.identify(row["thread_id"])
                started = True
            elif kind == "turn.completed":
                thread = row.get("usage")
                run.complete = True
                notice = None
            elif kind == "error":
                notice = row.get("message", "")
                run.messages.append({"role": "notice", "text": notice})
            elif kind == "turn.failed":
                notice = None
                run.complete = True
                error = row.get("error") or row
                run.problem(error.get("message", ""))
            elif kind in ("item.started", "item.completed"):
                item = row["item"]
                if item["type"] == "agent_message" and kind == "item.completed":
                    run.final = item["text"]
                    run.messages.append({"role": "assistant", "text": run.final})
                elif item["type"] == "mcp_tool_call":
                    name = item["tool"]
                    if item["server"] == "hournull" and name not in HELPERS:
                        name = "mcp__hournull__" + name
                    elif (
                        item["server"] not in {"codex", "hournull"}
                        or name not in HELPERS
                        or item["arguments"].get("server", "hournull") != "hournull"
                    ):
                        run.failed = True
                    run.call(item["id"], name, item["arguments"])
                    if kind == "item.completed":
                        if item.get("result") is not None:
                            run.reply(
                                item["id"],
                                item["result"].get("content", []),
                                item.get("status") == "failed" or bool(item.get("error")),
                            )
                        elif item.get("error") is not None:
                            run.reply(item["id"], item["error"].get("message", ""), True)
                elif item["type"] == "error":
                    run.messages.append({"role": "notice", "text": item["message"]})
                    if item["message"].startswith("model rerouted:"):
                        route = item["message"].removeprefix("model rerouted:").strip()
                        source, _, target = route.partition(" -> ")
                        run.switch(source or model, target.partition(" (")[0] or "another model")
                elif item["type"] not in {"reasoning", "agent_message", "todo_list"}:
                    run.failed = True
        if notice is not None:
            run.problem(notice)
        if started and run.session:
            entries = await asyncio.to_thread(records, self.home, run.session)
            for entry in entries:
                if entry.get("type") == "session_meta":
                    if (reported := entry.get("cli_version")) and reported != self.version:
                        run.switch(self.version, reported)
                elif "turn_token_usage" in entry and (actual := entry.get("model")):
                    initial = self.models.setdefault(run.session, actual)
                    if initial != actual:
                        run.switch(initial, actual)
            inventory(run, entries, HELPERS)
            account(run, entries, thread, self.previous, session)
        elif not expired and not run.failure:
            run.failed = True
        return run.finish(mcp_config.with_suffix(".transcript.json"), code, expired)


def variable(reference: str) -> str:
    """Return NAME from a reference written as ${NAME}. Raise ValueError for any other text."""
    if not reference.startswith("${") or not reference.endswith("}"):
        raise ValueError(
            "The MCP settings hold a server login that is not written as ${NAME}. "
            "Name an environment variable for it with --server-header."
        )
    return reference[2:-1]


def factory(table: Mapping[str, object]) -> Codex:
    """Return the Codex agent. It has no settings of its own."""
    return Codex()
