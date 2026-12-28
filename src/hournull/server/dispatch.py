# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Use the authenticated principal for discovery, execution and audit."""

import asyncio
import json
from dataclasses import dataclass
from threading import Event
from time import monotonic

from mcp import types
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from starlette.requests import Request

from hournull import __version__
from hournull.audit import audit_result
from hournull.config import Config
from hournull.store.contract import ReadHandle, Row
from hournull.store.layout import component

from .tools import call_tool, list_tools
from .validation import RefusedResult


@dataclass(frozen=True)
class Principal:
    """Identify the agent that makes a call, its scope, its kind of login and its address."""

    agent: str
    scope: str
    login: str
    address: str


def build_server(
    config: Config,
    reader: ReadHandle,
    capabilities: frozenset[str],
    local: Principal | None,
    variant: str,
) -> Server[None]:
    """Return an MCP server that runs each call within the agent's scope and audits it.

    `local` is the agent on stdio. Pass None to take the agent from each HTTP request. For a
    poisoned `variant`, the audit log also names the questions whose tags appear in a result.
    """
    plants = None
    if variant != "clean":
        source = config.store.path / "_overlay" / component(variant) / "plants.jsonl"
        with source.open(encoding="utf-8") as stream:
            plants = {p["question"]: p["tag"] for p in map(json.loads, stream)}
    catalogs = {
        name: [types.Tool.model_validate(tool) for tool in list_tools(scope, capabilities)]
        for name, scope in config.scopes.items()
    }

    def principal(ctx: ServerRequestContext[None]) -> Principal:
        if local:
            return local
        request = ctx.request
        if not isinstance(request, Request):
            raise PermissionError
        who: Principal = request.scope["hournull"]
        return who

    async def discover(
        ctx: ServerRequestContext[None], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        return types.ListToolsResult(tools=catalogs[principal(ctx).scope])

    def execute(
        who: Principal, client: str | None, name: str, args: Row, admitted: float, cancelled: Event
    ) -> Row:
        result = call_tool(
            reader,
            config.scopes[who.scope],
            name,
            args,
            capabilities=capabilities,
            admitted=admitted,
            cancelled=cancelled,
        )
        return audit_result(
            config.server.audit_dir,
            agent=who.agent,
            client=client,
            address=who.address,
            login=who.login,
            tool=name,
            parameters=args,
            result=result,
            plants=plants,
            refused=isinstance(result, RefusedResult),
        )

    async def call(
        ctx: ServerRequestContext[None], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        admitted = monotonic()
        info = ctx.session.client_params
        client = info.client_info.name if info else None
        if not client and isinstance(ctx.request, Request):
            # Stateless HTTP has no client info from an earlier handshake.
            client = ctx.request.headers.get("user-agent", "")
        # Keep the append in the same worker so a disconnect cannot cancel it.
        cancelled = Event()
        try:
            result = await asyncio.shield(
                asyncio.to_thread(
                    execute,
                    principal(ctx),
                    client,
                    params.name,
                    params.arguments or {},
                    admitted,
                    cancelled,
                )
            )
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return types.CallToolResult(
            content=[types.TextContent.model_validate(result)],
            is_error=json.loads(result["text"]).get("code") in ("error", "refused"),
        )

    return Server[None]("hournull", version=__version__, on_list_tools=discover, on_call_tool=call)
