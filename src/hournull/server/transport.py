# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Serve MCP over the process streams or authenticated stateless HTTP."""

from time import time
from typing import cast
from urllib.parse import urlsplit

import uvicorn
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend
from mcp.server.auth.provider import TokenVerifier
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import HTTPConnection
from starlette.responses import Response
from starlette.types import Receive, Scope, Send

from hournull.config import Config, ConfigError

from . import is_loopback
from .dispatch import Principal


async def stdio(server: Server[None]) -> None:
    """Serve one agent over standard input and output until it disconnects."""
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


def origin(url: str, *, public: bool = False) -> tuple[str, str, int]:
    """Return the scheme, host and port of a URL.

    Raise ValueError if it is not a plain HTTP or HTTPS address. Only a `public` URL may have a
    path.
    """
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or (parsed.path and not public)
        or any(c.isspace() for c in url)
    ):
        raise ValueError
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    return parsed.scheme, parsed.hostname, port


def http(server: Server[None], config: Config, verifier: TokenVerifier) -> None:
    """Serve agents over HTTP until the process stops.

    Answer 401 to a failed login and 403 to a foreign Origin. Raise ConfigError if server.public_url
    is not an HTTP or HTTPS URL.
    """
    settings = config.server
    scheme = "https" if settings.tls_cert else "http"
    parsed = urlsplit("//" + settings.http_bind)
    listen = (scheme, cast(str, parsed.hostname), cast(int, parsed.port))
    allowed = {listen}
    if settings.public_url:
        try:
            allowed.add(origin(settings.public_url, public=True))
        except ValueError:
            raise ConfigError("Set server.public_url to an HTTP or HTTPS URL.") from None
    _, host, port = listen
    loopback = is_loopback(host)
    aliases = ("localhost", "127.0.0.1", "::1")
    for protocol, name, number in tuple(allowed):
        if name in aliases:
            allowed.update((protocol, alias, number) for alias in aliases)
    hosts = set()
    for protocol, name, number in allowed:
        authority = f"[{name}]" if ":" in name else name
        hosts.add(f"{authority}:{number}")
        if number == (443 if protocol == "https" else 80):
            hosts.add(authority)
    auth = BearerAuthBackend(verifier)
    app = server.streamable_http_app(
        stateless_http=True,
        json_response=True,
        host=host,
        transport_security=TransportSecuritySettings(
            # handle() checks Origin itself, before the login and for repeated headers.
            validate_origin=False,
            validate_host=loopback,
            allowed_hosts=sorted(hosts),
        ),
    )

    async def handle(scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await app(scope, receive, send)
            return
        connection = HTTPConnection(scope)
        origins = connection.headers.getlist("origin")
        if origins:
            try:
                valid = len(origins) == 1 and origin(origins[0]) in allowed
            except ValueError:
                valid = False
            if not valid:
                await Response(status_code=403)(scope, receive, send)
                return
        try:
            login = (
                await auth.authenticate(connection)
                if len(connection.headers.getlist("authorization")) == 1
                else None
            )
            token = login[1].access_token if login else None
            if (
                not token
                or not token.client_id.strip()
                or len(token.scopes) != 1
                or token.scopes[0] not in config.scopes
                or not connection.client
                or (token.expires_at is not None and token.expires_at <= time())
            ):
                raise PermissionError
            mode = config.auth.mode
            scope["hournull"] = Principal(
                token.client_id,
                token.scopes[0],
                "token" if mode == "tokens" else mode,
                connection.client.host,
            )
        except Exception:
            await Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})(
                scope, receive, send
            )
            return
        await app(scope, receive, send)

    uvicorn.run(
        handle,
        host=host,
        port=port,
        proxy_headers=False,
        access_log=False,
        ssl_certfile=settings.tls_cert,
        ssl_keyfile=settings.tls_key,
        ws="none",
    )
