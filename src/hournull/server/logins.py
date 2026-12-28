# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Resolve bearer credentials to a single configured scope."""

import asyncio
import hmac
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
from typing import cast
from urllib.parse import urlsplit

import jwt
from mcp.server.auth.provider import AccessToken, TokenVerifier

from hournull.config import Config, ConfigError
from hournull.plugins import Registry

from . import is_loopback

_LOGIN_TIMEOUT = 5


class Tokens:
    """Check tokens against the SHA-256 digests in the settings file."""

    def __init__(self, config: Config):
        self.agents = config.agents

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return the agent and scope of a token, or None if it is unknown or expired."""
        digest = sha256(token.encode()).hexdigest().encode()
        matches = [
            a for a in self.agents if hmac.compare_digest(a.token_sha256.lower().encode(), digest)
        ]
        if not token or len(matches) != 1:
            return None
        agent = matches[0]
        if agent.expires and datetime.fromisoformat(agent.expires) <= datetime.now(UTC):
            return None
        return AccessToken(token=token, client_id=agent.id, scopes=[agent.scope])


class IdentityProvider:
    """Check tokens that an identity provider signed.

    Raise ConfigError if server.public_url or a setting in [auth.idp] is missing or unsafe.
    """

    def __init__(self, config: Config):
        self.idp = config.auth.idp
        self.audience = config.server.public_url
        if not self.audience:
            raise ConfigError("Set server.public_url for identity-provider login over HTTP.")
        if not self.idp.issuer or not self.idp.jwks_url:
            raise ConfigError("Set auth.idp.issuer and auth.idp.jwks_url.")
        try:
            url = urlsplit(self.idp.jwks_url)
            if (
                not url.hostname
                or url.username is not None
                or url.port == 0
                or any(c.isspace() for c in self.idp.jwks_url)
                or not (
                    url.scheme == "https" or (url.scheme == "http" and is_loopback(url.hostname))
                )
            ):
                raise ValueError
            self.keys = jwt.PyJWKClient(self.idp.jwks_url, timeout=_LOGIN_TIMEOUT)
        except (ValueError, jwt.PyJWTError):
            raise ConfigError(
                "Use HTTPS for auth.idp.jwks_url. HTTP is allowed only on loopback."
            ) from None
        # Two checks can overlap without tying up the workers that run tools.
        self.pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="login")

    async def verify_token(self, token: str) -> AccessToken | None:
        """Return the agent and scope of a token, or None if it fails a check or takes too long."""
        try:
            # Include time queued behind other checks in the login deadline.
            async with asyncio.timeout(_LOGIN_TIMEOUT):
                return await asyncio.get_running_loop().run_in_executor(
                    self.pool, self._verify, token
                )
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, KeyError, OSError):
            return None

    def _verify(self, token: str) -> AccessToken | None:
        """Return an access token for one agent and scope, or None for rejected claims.

        Raise PyJWTError if the signature or a required claim fails verification.
        """
        alg = jwt.get_unverified_header(token).get("alg")
        if alg not in self.idp.algorithms or alg.lower().startswith(("none", "hs")):
            return None
        key = self.keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            key.key,
            algorithms=[alg],
            issuer=self.idp.issuer,
            audience=self.audience,
            options={"require": ["exp"]},
        )
        # PyJWT checks only whole seconds. Keep numeric claims at their original precision.
        if "nbf" in claims:
            start = claims["nbf"]
            if isinstance(start, str):
                start = float(start)
            if start > datetime.now(UTC).timestamp():
                return None
        name = claims.get(self.idp.agent_claim)
        if not isinstance(name, str) or not name.strip():
            return None
        values = claims.get(self.idp.scope_claim)
        if isinstance(values, str):
            values = values.split(" ")
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            return None
        scopes = [self.idp.scope_map[v] for v in values if v in self.idp.scope_map]
        if len(scopes) != 1:
            return None
        return AccessToken(token=token, client_id=name, scopes=scopes, resource=self.audience)


def verifier(config: Config) -> TokenVerifier:
    """Return the token verifier that auth.mode names.

    Raise ConfigError if its settings cannot be used and ValueError if it is not installed.
    """
    mode = config.auth.mode
    if mode == "tokens":
        return Tokens(config)
    if mode == "idp":
        return IdentityProvider(config)
    return cast(TokenVerifier, Registry().build("verifiers", mode, config.components))
