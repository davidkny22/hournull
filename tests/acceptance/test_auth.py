# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check bearer logins and Origin on the HTTP endpoint."""

import asyncio
import json
import secrets
import socket
from base64 import urlsafe_b64encode
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from time import time

import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from tests.server.connections import HOST, command, run, serving

from .paths import TIMEOUT
from .sessions import add, controls, events, prepare


async def request(url, token, status, case, origin=None, *, reader=False):
    """Send one search and check the HTTP status of the reply."""
    headers = {"Authorization": "Bearer " + token}
    if origin:
        headers["Origin"] = origin
    responses = []

    async def observe(response):
        if response.request.method == "POST":
            responses.append(response.status_code)

    async def search():
        async with (
            httpx2.AsyncClient(
                headers=headers, trust_env=False, event_hooks={"response": [observe]}
            ) as http,
            Client(
                streamable_http_client(url, http_client=http),
                mode="2026-07-28",
                read_timeout_seconds=TIMEOUT,
            ) as agent,
        ):
            if reader:
                tools = {tool.name for tool in (await agent.list_tools()).tools}
                assert "search_events" in tools and "sql" not in tools
            return await agent.call_tool("search_events", {})

    # The SDK can wrap a rejected HTTP response in a transport exception.
    (result,) = await asyncio.gather(search(), return_exceptions=True)
    assert responses and responses[-1] == status, (case, responses)
    if status == 200:
        if isinstance(result, BaseException):
            raise result
        assert not result.is_error
        assert json.loads(result.content[0].text)["total_matched"] == 1
    else:
        assert isinstance(result, BaseException), case


def test_tokens_and_origin(tmp_path):
    path, url = prepare(tmp_path)
    token = add(path, "current")
    yesterday = datetime.now(UTC) - timedelta(days=1)
    old = add(path, "former", "--expires", yesterday.isoformat())
    origin = url.removesuffix("/mcp")
    with serving(path, url, env=controls("disconnect_auth")), socket.socket() as probe:
        probe.bind((HOST, 0))
        other = f"http://{HOST}:{probe.getsockname()[1]}"
        run(request(url, token, 200, "current", origin))
        run(request(url, old, 401, "expired token"))
        run(request(url, secrets.token_urlsafe(32), 401, "wrong token"))
        run(request(url, token, 403, "wrong port", other))
        run(request(url, token, 403, "wrong scheme", origin.replace("http:", "https:")))
        run(request(url, token, 200, "current again"))
    for entry in events(path, 2):
        assert entry["ai_agent"]["uid"] == "current"
        assert entry["metadata"]["labels"] == ["token"]


@contextmanager
def issuer(secret=None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    """Serve a key set on this computer. Yield its address and the signing key."""
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    keys = [dict(public, kid="local", alg="RS256")]
    if secret is not None:
        encoded = urlsafe_b64encode(secret).rstrip(b"=").decode()
        keys.append(dict(kty="oct", kid="shared", alg="HS256", k=encoded))
    document = json.dumps({"keys": keys}).encode()
    fetched = []

    class Keys(BaseHTTPRequestHandler):
        def do_GET(self):
            fetched.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(document)

    with HTTPServer((HOST, 0), Keys) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://{HOST}:{server.server_port}", key
            assert "/keys" in fetched
        finally:
            server.shutdown()
            thread.join(timeout=TIMEOUT)


def provider(tmp_path, address, extra=""):
    """Write a configuration that names this address. Return its path and the server's URL."""
    path, url = prepare(
        tmp_path,
        f"""
[auth]
mode="idp"
[auth.idp]
issuer="{address}"
jwks_url="{address}/keys"
scope_map={{ read="reader", query="power" }}
{extra}
""",
    )
    path.write_text(path.read_text().replace("[server]", f'[server]\npublic_url="{url}"'))
    return path, url


def test_start_time(tmp_path):
    with issuer() as (address, key):
        path, url = provider(tmp_path, address)
        now = int(time()) + 0.25
        env = dict(controls(point="login_time"), LOGIN_TIME=str(now))
        claims = dict(iss=address, aud=url, scope="read", exp=now + TIMEOUT)
        failures = []
        with serving(path, url, env=env):
            for name, start, status in (
                ("later", now + 0.25, 401),
                ("future", now + 1, 401),
                ("equal", now, 200),
                ("earlier", now - 0.125, 200),
                ("absent", None, 200),
            ):
                data = dict(claims, sub=name)
                if start is not None:
                    data["nbf"] = start
                token = jwt.encode(data, key, algorithm="RS256", headers={"kid": "local"})
                try:
                    run(request(url, token, status, name))
                except AssertionError as exc:
                    failures.append((name, str(exc)))
        assert not failures, failures
        assert [e["ai_agent"]["uid"] for e in events(path, 3)] == ["equal", "earlier", "absent"]


def test_identity_provider(tmp_path):
    shared = secrets.token_bytes(32)  # HS256 uses a 256-bit key.
    with issuer(shared) as (address, key):
        path, url = prepare(
            tmp_path,
            f"""
[auth]
mode="idp"
[auth.idp]
issuer="{address}"
jwks_url="{address}/keys"
algorithms=["RS256","none","HS256"]
scope_map={{ read="reader", query="power" }}
""",
        )
        refused = command(path, "serve", "--http")
        assert refused.returncode == 2 and "server.public_url" in refused.stderr
        path.write_text(path.read_text().replace("[server]", f'[server]\npublic_url="{url}"'))
        now = int(time())
        claims = dict(iss=address, sub="analyst", aud=url, scope="read", exp=now + TIMEOUT * 10)

        def sign(data, algorithm="RS256"):
            secret = {"RS256": key, "none": None, "HS256": secrets.token_bytes(32)}[algorithm]
            return jwt.encode(data, secret, algorithm=algorithm, headers={"kid": "local"})

        valid = sign(claims)
        header, signature = valid.rsplit(".", 1)
        changed = "B" if signature.startswith("A") else "A"
        cases = {
            "wrong audience": sign(dict(claims, aud=address)),
            "wrong issuer": sign(dict(claims, iss=url)),
            "missing expiry": sign({k: v for k, v in claims.items() if k != "exp"}),
            "expired": sign(dict(claims, exp=now - 1)),
            "bad signature": header + "." + changed + signature[1:],
            "unsigned": sign(claims, "none"),
            "HS256": sign(claims, "HS256"),
            "symmetric": jwt.encode(claims, shared, algorithm="HS256", headers={"kid": "shared"}),
            "two mapped scopes": sign(dict(claims, scope=["read", "query"])),
            "two mapped words": sign(dict(claims, scope="read query")),
        }
        with serving(path, url, env=controls("skip_audience")):
            run(request(url, valid, 200, "valid"))
            for case, token in cases.items():
                run(request(url, token, 401, case))
            run(request(url, sign(dict(claims, sub="second", scope=["read"])), 200, "array"))
        log = events(path, 2)
        assert [e["ai_agent"]["uid"] for e in log] == ["analyst", "second"]
        assert all(e["metadata"]["labels"] == ["idp"] for e in log)


async def check_login(path, url, token, status, case, accepted):
    """Send one search and compare the agents in the log with the expected ones."""
    await request(url, token, status, case, reader=status == 200)
    log = events(path, len(accepted))
    assert [entry["ai_agent"]["uid"] for entry in log] == accepted


def test_custom_claims(tmp_path):
    with issuer() as (address, key):
        path, url = provider(tmp_path, address, 'agent_claim="employee"\nscope_claim="grants"')
        claims = dict(
            iss=address,
            aud=url,
            exp=int(time()) + TIMEOUT * 10,
            sub="other",
            scope="query",
            employee="analyst",
            grants="read",
        )
        accepted = []
        with serving(path, url):
            for name, data, status in (
                ("words", dict(claims, grants="extra read"), 200),
                ("array", dict(claims, grants=["read", "extra"]), 200),
                ("missing agent", {k: v for k, v in claims.items() if k != "employee"}, 401),
                ("empty agent", dict(claims, employee=""), 401),
                ("numeric agent", dict(claims, employee=1), 401),
                ("missing scope", {k: v for k, v in claims.items() if k != "grants"}, 401),
                ("unmapped", dict(claims, grants="extra"), 401),
                ("ambiguous", dict(claims, grants=["read", "query"]), 401),
            ):
                token = jwt.encode(data, key, algorithm="RS256", headers={"kid": "local"})
                if status == 200:
                    accepted.append("analyst")
                run(check_login(path, url, token, status, name, accepted))


def test_registered_verifier(tmp_path, monkeypatch):
    dist = tmp_path / "company-1.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: company\nVersion: 1\n")
    (dist / "entry_points.txt").write_text("[hournull.verifiers]\ncompany=company:Verifier\n")
    (tmp_path / "company.py").write_text("""
from mcp.server.auth.provider import AccessToken

class Verifier:
    def __init__(self, table):
        self.answers = {
            "valid": ("visitor", ["reader"]),
            "denied": None,
            "error": ValueError(),
            "empty": ("", ["reader"]),
            "missing": ("visitor", []),
            "multiple": ("visitor", ["reader", "power"]),
            "unknown": ("visitor", ["unknown"]),
        }

    async def verify_token(self, token):
        answer = self.answers[token]
        if isinstance(answer, Exception):
            raise answer
        if answer is None:
            return None
        agent, scopes = answer
        return AccessToken(token=token, client_id=agent, scopes=scopes)
""")
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    path, url = prepare(tmp_path, '[auth]\nmode="company"\n[components.verifiers.company]\n')
    with serving(path, url):
        run(check_login(path, url, "valid", 200, "valid", ["visitor"]))
        for token in ("denied", "error", "empty", "missing", "multiple", "unknown"):
            run(check_login(path, url, token, 401, token, ["visitor"]))
    assert events(path, 1)[0]["metadata"]["labels"] == ["company"]
