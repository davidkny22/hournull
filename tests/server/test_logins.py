# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from time import time

import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from .connections import HOST, client, command, configure, records, run, serving


def test_tokens(setup):
    path, _ = setup
    url = configure(path)
    expired = command(
        path, "agents", "add", "old", "--scope", "reader", "--expires", "1970-01-01T00:00:00"
    )
    assert expired.returncode == 0
    with serving(path, url), httpx2.Client(trust_env=False) as h:
        for token in (expired.stdout.strip(), "wrong"):
            assert h.post(url, headers={"Authorization": "Bearer " + token}).status_code == 401
        assert h.post(url).status_code == 401
    assert not records(path)


def test_idp(setup):
    path, _ = setup
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    document = json.dumps({"keys": [dict(key, kid="local", alg="RS256")]}).encode()
    fetches = []

    class Keys(BaseHTTPRequestHandler):
        def do_GET(self):
            fetches.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(document)

    with HTTPServer((HOST, 0), Keys) as keys:
        thread = Thread(target=keys.serve_forever, daemon=True)
        thread.start()
        try:
            url = configure(path)
            with path.open("a") as stream:
                stream.write(f"""
[auth]
mode="idp"
[auth.idp]
issuer="local"
jwks_url="http://{HOST}:{keys.server_port}/keys"
algorithms=["RS256","HS256","none"]
scope_map={{ read="reader", query="power" }}
""")
            path.write_text(path.read_text().replace("[server]", f'[server]\npublic_url="{url}"'))
            now = int(time())
            claims = {
                "sub": "bot",
                "iss": "local",
                "aud": ["other", url],
                "exp": now + 600,
                "scope": "other read",
            }

            def sign(data, alg="RS256"):
                secret = {"RS256": private, "none": None, "HS256": "x" * 32}[alg]
                return jwt.encode(data, secret, algorithm=alg, headers={"kid": "local"})

            async def accepted(token):
                async with client(path, url, "bot", token) as c:
                    assert (await c.list_tools()).tools
                    assert not (await c.call_tool("search_events", {})).is_error

            with serving(path, url), httpx2.Client(trust_env=False) as h:
                run(accepted(sign(claims)))
                run(accepted(sign(dict(claims, scope=["read"]))))
                valid = sign(claims)
                prefix, signature = valid.rsplit(".", 1)
                invalid = [
                    prefix + "." + ("B" if signature[0] == "A" else "A") + signature[1:],
                    sign(claims, "none"),
                    sign(claims, "HS256"),
                    sign({k: v for k, v in claims.items() if k != "exp"}),
                ]
                for change in (
                    {"aud": "other"},
                    {"iss": "other"},
                    {"exp": now - 60},
                    {"nbf": now + 600},
                    {"sub": ""},
                    {"sub": 5},
                    {"scope": "unknown"},
                    {"scope": "read read"},
                    {"scope": ["read", "query"]},
                    {"scope": {"read": True}},
                ):
                    invalid.append(sign(claims | change))
                for token in invalid:
                    assert (
                        h.post(url, headers={"Authorization": "Bearer " + token}).status_code == 401
                    )
            assert fetches == ["/keys"]
            log = records(path)
            assert len(log) == 2
            assert all(
                e["metadata"]["labels"] == ["idp"] and e["ai_agent"]["uid"] == "bot" for e in log
            )
        finally:
            keys.shutdown()
            thread.join(timeout=5)


def test_login_deadline_and_worker_isolation(setup, monkeypatch):
    import asyncio
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from hournull.config import load_config
    from hournull.server.logins import IdentityProvider

    path, _ = setup
    path.write_text("""
[server]
public_url="https://service.invalid"
[auth]
mode="idp"
[auth.idp]
issuer="local"
jwks_url="https://keys.invalid/jwks"
""")
    provider = IdentityProvider(load_config(path))
    release = Event()
    finished = Event()

    async def exercise():
        loop = asyncio.get_running_loop()
        loop.set_default_executor(ThreadPoolExecutor(max_workers=1))
        entered = asyncio.Event()

        def slow(token):
            loop.call_soon_threadsafe(entered.set)
            release.wait()
            finished.set()
            raise jwt.PyJWKClientError("The key set is unavailable.")

        monkeypatch.setattr(provider, "_verify", slow)
        pending = asyncio.create_task(provider.verify_token("example"))
        try:
            await asyncio.wait_for(entered.wait(), timeout=30)
            # A login on the single default worker would block this call.
            assert await asyncio.wait_for(asyncio.to_thread(bool, True), timeout=30)
            assert await asyncio.wait_for(pending, timeout=30) is None
            assert not finished.is_set()
        finally:
            release.set()
            provider.pool.shutdown()

    run(exercise())


def test_token_comparison_uses_constant_time_primitive(setup, monkeypatch):
    import asyncio
    import hmac
    from dataclasses import replace
    from hashlib import sha256

    from hournull.config import load_config
    from hournull.config.schema import Agent
    from hournull.server.logins import Tokens

    token = "fixture-token"  # noqa: S105 - This is a local test credential.
    agent = Agent(id="bot", scope="reader", token_sha256=sha256(token.encode()).hexdigest())
    verifier = Tokens(replace(load_config(setup[0]), agents=(agent,)))
    calls = []

    def comparison(left, right):
        calls.append(True)
        return decision

    monkeypatch.setattr(hmac, "compare_digest", comparison)
    for decision in (False, True):
        calls.clear()
        result = asyncio.run(verifier.verify_token(token))
        assert calls
        assert (result is not None) == decision


def test_uppercase_digest(setup):
    from hashlib import sha256

    path, _ = setup
    url = configure(path)
    added = command(path, "agents", "add", "local", "--scope", "reader")
    assert added.returncode == 0
    token = added.stdout.strip()
    digest = sha256(token.encode()).hexdigest()
    config = path.read_text()
    assert digest in config
    path.write_text(config.replace(digest, digest.upper()))

    async def exercise():
        async with client(path, url, None, token) as session:
            assert (await session.list_tools()).tools

    with serving(path, url):
        run(exercise())
