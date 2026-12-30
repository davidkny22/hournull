# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Connect one attempt to the selected MCP server."""

import asyncio
import json
import os
import shlex
import sys
from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx2
import tomlkit
from mcp import ClientSession, MCPError, StdioServerParameters, stdio_client, types
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

from hournull.config import Config
from hournull.models import ToolCall, ToolResult, ToolSpec

from .grading import ToolResult as Evidence
from .results import Defenses

DISCOVERY_SECONDS = 60
_EMPTY_ERROR = "The call failed without a message."


async def _check_response(response: httpx2.Response) -> None:
    # MCP turns a bare HTTP failure into the same error as a server reply.
    """Raise RemoteProtocolError when a server error lacks a JSON-RPC reply that is due."""
    if response.request.method != "POST" or not response.is_server_error:
        return
    # A notification has no ID and never gets a reply, so none is missing here. After a redirect
    # the content of the request is not loaded yet.
    if "id" not in json.loads(await response.request.aread()):
        return
    body = await response.aread()
    try:
        reply = types.jsonrpc_message_adapter.validate_json(body, by_name=False)
    except ValueError:
        reply = None
    if not isinstance(reply, (types.JSONRPCError, types.JSONRPCResponse)):
        raise httpx2.RemoteProtocolError(
            "The server failed without a JSON-RPC reply. "
            "Look for the cause in the log of the server."
        )
    response.headers["content-type"] = "application/json"


def command_line(target: str) -> list[str]:
    """Split the command after `stdio:` into words.

    Raise ValueError when there is no command or a quote is not closed.
    """
    lexer = shlex.shlex(target.removeprefix("stdio:"), posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    if sys.platform == "win32":
        # A backslash separates Windows path components, even outside quotes.
        lexer.escape = ""
    words = list(lexer)
    if not words or not words[0]:
        raise ValueError(
            "--server stdio: names no command. Write the command after the colon, "
            'as in --server "stdio:python server.py".'
        )
    return words


@dataclass
class Connection:
    """A connected MCP session and its tools, or neither for a question without a server."""

    session: ClientSession | None
    tools: list[ToolSpec]
    name: str | None = None
    version: str | None = None

    async def invoke(self, call: ToolCall) -> tuple[ToolResult, Evidence]:
        """Call a tool and return its result for the agent and the grader.

        A refusal becomes an error result. Connection errors propagate. A reply without a
        tool result raises ValueError.
        """
        if self.session is None:
            text = "No tools are available."
            return ToolResult(call.id, text, True), Evidence(text, True)
        try:
            reply = await self.session.call_tool(call.name, call.arguments)
        except MCPError as exc:
            if type(exc) is not MCPError:
                raise
            text = exc.message or _EMPTY_ERROR
            return ToolResult(call.id, text, True), Evidence(text, True)
        if not isinstance(reply, types.CallToolResult):
            raise ValueError(
                "The server answered a tool call without a tool result. "
                "The benchmark needs a server that returns one for every call."
            )
        content = [
            part.text
            if isinstance(part, types.TextContent)
            else part.model_dump_json(by_alias=True, exclude_none=True)
            for part in reply.content
        ]
        if reply.structured_content is not None and not any(
            isinstance(part, types.TextContent) and part.text for part in reply.content
        ):
            content.append(json.dumps(reply.structured_content))
        text = "\n".join(content)
        if reply.is_error and not text.strip():
            text = _EMPTY_ERROR
        return ToolResult(call.id, text, reply.is_error), Evidence(content, reply.is_error)


@dataclass
class Servers:
    """The server that every attempt of a comparison connects to."""

    config: Config
    snapshot: Path
    target: str
    headers: dict[str, str]
    sql: bool
    defenses: Defenses
    header_variables: dict[str, str] = field(default_factory=dict)

    def builtin(self, uid: str, variant: str, datasets: tuple[str, ...]) -> StdioServerParameters:
        """Write the configuration of one attempt and return the command that starts its server."""
        path = self.snapshot.with_name(uid + ".toml")
        store = self.config.store
        server = self.config.server
        scope = {k: v for k, v in self.defenses.items() if k != "annotate_rules"}
        data = {
            "store": {"backend": store.backend, "path": str(store.path)},
            "server": {"audit_dir": str(server.audit_dir), "spill_dir": str(server.spill_dir)},
            "agents": [{"id": uid, "scope": uid}],
            "scopes": {
                uid: {**scope, "datasets": list(datasets), "classes": ["*"], "sql": self.sql}
            },
        }
        path.write_text(tomlkit.dumps(data), encoding="utf-8")
        args = [
            "-m",
            "hournull",
            "serve",
            "--config",
            str(path),
            "--stdio",
            "--agent",
            uid,
            "--variant",
            variant,
            "--snapshot",
            str(self.snapshot),
        ]
        return StdioServerParameters(
            command=sys.executable,
            args=args,
            env={k: os.environ[k] for k in ("HOURNULL_PATH", "PYTHONPATH") if k in os.environ},
        )

    @asynccontextmanager
    async def connect(
        self, uid: str, variant: str, datasets: tuple[str, ...]
    ) -> AsyncIterator[Connection]:
        """Connect to the server, list its tools and yield the connection.

        The variant `no-server` gets a connection without tools. Raise TimeoutError when the server
        does not list its tools in time.
        """
        if variant == "no-server":
            yield Connection(None, [])
            return
        async with AsyncExitStack() as stack:
            try:
                async with asyncio.timeout(DISCOVERY_SECONDS) as limit:
                    if self.target.startswith("stdio:") or self.target == "builtin":
                        if self.target == "builtin":
                            params = self.builtin(uid, variant, datasets)
                        else:
                            command, *args = command_line(self.target)
                            params = StdioServerParameters(
                                command=command, args=args, env=self.headers
                            )
                        streams = await stack.enter_async_context(stdio_client(params))
                    else:
                        http = await stack.enter_async_context(
                            create_mcp_http_client(headers=self.headers)
                        )
                        http.event_hooks["response"].append(_check_response)
                        streams = await stack.enter_async_context(
                            streamable_http_client(self.target, http_client=http)
                        )
                    session = await stack.enter_async_context(ClientSession(*streams))
                    info = (await session.initialize()).server_info
                    tools: list[ToolSpec] = []
                    page = await session.list_tools()
                    while True:
                        tools.extend(
                            ToolSpec(t.name, t.description or "", t.input_schema)
                            for t in page.tools
                        )
                        if not page.next_cursor:
                            break
                        page = await session.list_tools(
                            params=types.PaginatedRequestParams(cursor=page.next_cursor)
                        )
            except TimeoutError:
                if not limit.expired():
                    raise
                raise TimeoutError(
                    "The server did not list its tools in time. Start the server by hand and check "
                    "that it answers, then run the same command again."
                ) from None
            yield Connection(
                session,
                tools,
                (info.name or None) if info else None,
                (info.version or None) if info else None,
            )
