# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import socket
from importlib.metadata import version
from urllib.parse import urlsplit

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from .connections import command, configure, records, run, serving


@pytest.fixture
def http_server(setup):
    path, _ = setup
    url = configure(path)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        public_port = probe.getsockname()[1]
    path.write_text(
        path.read_text().replace(
            "[server]", f'[server]\npublic_url="https://localhost:{public_port}/mcp"'
        )
    )
    added = command(path, "agents", "add", "bot", "--scope", "reader")
    assert added.returncode == 0
    with serving(path, url):
        yield path, url, {"Authorization": "Bearer " + added.stdout.strip()}


def test_loopback_headers(http_server):
    path, url, headers = http_server
    from hournull.config import load_config

    public_port = urlsplit(load_config(path).server.public_url).port
    port = urlsplit(url).port
    headers["Accept"] = "application/json, text/event-stream"
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    with httpx2.Client(trust_env=False, headers=headers) as h:
        for alias, allowed_port, scheme in (
            (alias, p, scheme)
            for alias in ("localhost", "127.0.0.1", "[::1]")
            for p, scheme in ((port, "http"), (public_port, "https"))
        ):
            host = f"{alias}:{allowed_port}"
            response = h.post(
                url, json=body, headers={"Host": host, "Origin": scheme + "://" + host}
            )
            assert response.status_code == 200
            tools = response.json()["result"]["tools"]
            assert isinstance(tools, list) and tools
            wrong_scheme = "https" if scheme == "http" else "http"
            assert (
                h.post(url, json=body, headers={"Origin": wrong_scheme + "://" + host}).status_code
                == 403
            )
        for host in (f"unrelated.invalid:{port}", f"localhost:{port - 1}"):
            assert h.post(url, json=body, headers={"Host": host}).status_code == 421
            assert h.post(url, json=body, headers={"Origin": "http://" + host}).status_code == 403


def test_handshake_client(http_server):
    path, url, headers = http_server
    agent = "legacy-client/" + "a" * 200

    async def search():
        async with httpx2.AsyncClient(headers=headers, trust_env=False) as h:
            h.headers["User-Agent"] = agent
            async with Client(
                streamable_http_client(url, http_client=h), mode="legacy", read_timeout_seconds=20
            ) as c:
                assert c.server_info.version == version("hournull")
                assert not (await c.call_tool("search_events", {})).is_error
                h.headers["User-Agent"] = agent + "-second"
                assert not (await c.call_tool("search_events", {})).is_error
                del h.headers["User-Agent"]
                assert not (await c.call_tool("search_events", {})).is_error

    run(search())
    assert [e["actor"]["application"]["name"] for e in records(path)] == [
        agent,
        agent + "-second",
        "unknown",
    ]


@pytest.mark.parametrize(
    ("bind", "public_url"),
    [
        ("0.0.0.0", ""),  # noqa: S104 - The ASGI test opens no socket.
        ("192.0.2.1", "https://service.invalid/mcp"),
    ],
)
def test_host_on_network_bind(setup, monkeypatch, bind, public_url):
    from hournull.config import load_config
    from hournull.server import open_backend, transport
    from hournull.server.dispatch import build_server
    from hournull.server.logins import verifier

    path, _ = setup
    path.write_text(f"""
[server]
http_bind = "{bind}:8740"
tls_cert = "cert.pem"
tls_key = "key.pem"
public_url = "{public_url}"
[scopes.reader]
classes=["*"]
datasets=["*"]
""")
    added = command(path, "agents", "add", "bot", "--scope", "reader")
    assert added.returncode == 0
    (path.parent / "cert.pem").touch()
    (path.parent / "key.pem").touch()
    config = load_config(path)
    reader, capabilities = open_backend(config, path, "clean", None)
    server = build_server(config, reader, capabilities, None, "clean")
    headers = {
        "Authorization": "Bearer " + added.stdout.strip(),
        "Accept": "application/json, text/event-stream",
    }
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

    async def exercise(app):
        async with (
            server.session_manager.run(),
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), headers=headers) as h,
        ):
            for host in (
                f"{bind}:8740",
                "service.invalid",
                "localhost:8740",
                "unrelated.invalid:8740",
            ):
                response = await h.post(f"https://{host}/mcp", json=body)
                assert response.status_code == 200
                tools = response.json()["result"]["tools"]
                assert isinstance(tools, list) and tools
            url = "https://unrelated.invalid:8740/mcp"
            foreign = await h.post(
                url, json=body, headers={"Origin": "https://unrelated.invalid:8740"}
            )
            assert foreign.status_code == 403
            del h.headers["Authorization"]
            assert (await h.post(url, json=body)).status_code == 401

    # Exercise the ASGI application without opening a network listener.
    monkeypatch.setattr(transport.uvicorn, "run", lambda app, **kw: run(exercise(app)))
    transport.http(server, config, verifier(config))
