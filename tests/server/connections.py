# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run the installed command on a private loopback port."""

import asyncio
import json
import socket
import subprocess
import sys
from contextlib import asynccontextmanager, contextmanager
from time import monotonic, sleep

import httpx2
from mcp import Client, Implementation, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

COMMAND = [sys.executable, "-m", "hournull"]
HOST = "127.0.0.1"


def command(path, *args, input=None):
    """Run an hournull command with a settings file and return the finished process."""
    return subprocess.run(  # noqa: S603
        [*COMMAND, "--config", str(path), *args],
        timeout=30,
        input=input,
        capture_output=True,
        text=True,
        check=False,
    )


def configure(path, extra=""):
    """Write settings with two scopes and a free port, and return the server's URL."""
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    path.write_text(
        f'[server]\nhttp_bind="{HOST}:{port}"\n'
        '[scopes.reader]\ndatasets=["logs"]\nclasses=["*"]\n'
        '[scopes.power]\ndatasets=["logs"]\nclasses=["*"]\nsql=true\n'
        "raise_claude_code_limit=true\nmax_bytes=40000\n" + extra
    )
    return f"http://{HOST}:{port}/mcp"


@contextmanager
def serving(path, url, *args, env=None):
    """Run the HTTP server for the length of a with block."""
    with subprocess.Popen(  # noqa: S603
        [*COMMAND, "--config", str(path), "serve", "--http", *args],
        stderr=subprocess.PIPE,
        env=env,
    ) as proc:
        try:
            deadline = monotonic() + 30
            while monotonic() < deadline:
                if proc.poll() is not None:
                    raise AssertionError(proc.stderr.read().decode())
                try:
                    with socket.create_connection(
                        (HOST, int(url.split(":")[2].split("/")[0])), timeout=1
                    ):
                        break
                except OSError:
                    sleep(0.05)
            else:
                raise TimeoutError
            yield
        finally:
            proc.kill()
            proc.wait(timeout=10)


@asynccontextmanager
async def client(path, url, name, token):
    """Yield an MCP client over HTTP, or over stdio if there is no URL."""
    if url:
        http = httpx2.AsyncClient(
            headers={"Authorization": "Bearer " + token, "X-Forwarded-For": "192.0.2.7"},
            trust_env=False,
        )
        transport = streamable_http_client(url, http_client=http)
    else:
        transport = StdioServerParameters(
            command=sys.executable,
            args=["-m", "hournull", "serve", "--config", str(path), "--stdio", "--agent", name],
        )
    c = Client(
        transport,
        mode="2026-07-28",
        client_info=Implementation(name="tester", version="1"),
        read_timeout_seconds=20,
    )

    try:
        async with c:
            yield c
    finally:
        if url:
            await http.aclose()


def records(path):
    """Return the events in the audit log beside the settings file."""
    return [
        json.loads(line)
        for p in sorted((path.parent / "hournull-audit").glob("audit-*.jsonl"))
        for line in p.read_bytes().splitlines()
    ]


def run(coro):
    """Run a coroutine and fail if it takes longer than 90 seconds."""
    asyncio.run(asyncio.wait_for(coro, timeout=90))
