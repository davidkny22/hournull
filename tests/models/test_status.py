# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Send the same status responses through every model family."""

import asyncio
import os
from unittest.mock import patch

import httpx2
import pytest

from hournull.models import ProviderError, ProviderRefusal, RetryableError
from hournull.models.connection import providers
from hournull.models.status import failure

from .test_setup import KEY, SETUPS, build


@pytest.mark.parametrize(
    "error",
    [
        {"code": "invalid_prompt", "message": "Invalid prompt: missing input."},
        {"code": "invalid_prompt", "message": "Unknown option: unflagged."},
        {"code": "invalid_input", "message": "The prompt was flagged."},
        {"type": "content_filter_error"},
        {"code": "data_inspection_failed_retry"},
        {"code": "13010"},
    ],
)
def test_ordinary_input_error(error):
    assert str(failure(400, "Bad request", {}, {"error": error})) == "Bad request"


def routes():
    """Return the first provider of each API family."""
    choices = {r["family"]: name for name, r in reversed(list(providers.items()))}
    return choices.values()


@pytest.mark.parametrize("route", routes())
def test_provider_status(route):
    env = dict(SETUPS[route][0])
    if route == "converse":
        env.update(AWS_BEARER_TOKEN_BEDROCK=KEY, AWS_EC2_METADATA_DISABLED="true")

    async def exchange():
        adapter = build(route)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "test")
        for status, code, headers, expected, delay in (
            (401, "login", {}, ProviderRefusal, None),
            (402, "payment", {}, ProviderRefusal, None),
            (403, "access", {}, ProviderRefusal, None),
            (404, "model", {}, ProviderRefusal, None),
            (429, "insufficient_quota", {}, ProviderRefusal, None),
            (400, "cyber_policy", {}, ProviderRefusal, None),
            (429, "rate_limit", {"Retry-After": "12"}, RetryableError, 12),
            (504, "timeout", {}, RetryableError, None),
            (529, "overloaded", {}, RetryableError, None),
            (503, "busy", {"retry-after-ms": "250"}, RetryableError, 0.25),
            (429, "rate_limit", {}, RetryableError, None),
            (400, "context_length_exceeded", {}, ProviderError, None),
        ):

            async def respond(
                client, request, *args, status=status, code=code, headers=headers, **kwargs
            ):
                return httpx2.Response(
                    status,
                    request=request,
                    headers=headers,
                    json={
                        "message": "Rejected " + KEY,
                        "error": {"code": code, "message": "Rejected " + KEY},
                    },
                )

            with (
                patch.object(httpx2.AsyncClient, "send", respond),
                pytest.raises(expected) as caught,
            ):
                await adapter.turn(conv)
            assert type(caught.value) is expected
            assert KEY not in str(caught.value)
            if expected is RetryableError:
                assert caught.value.retry_after == delay
            if expected is ProviderRefusal:
                assert str(status) in str(caught.value)

    with patch.dict(os.environ, env, clear=True):
        asyncio.run(asyncio.wait_for(exchange(), 30))


@pytest.mark.parametrize(
    "code,kind,expected",
    [
        (504, None, RetryableError),
        ("rate_limit_exceeded", None, RetryableError),
        ("server_error", "provider_overloaded", RetryableError),
        ("server_error", "authentication", ProviderRefusal),
        ("cyber_policy", None, ProviderRefusal),
        ("invalid_prompt", None, ProviderError),
    ],
)
def test_embedded_error(code, kind, expected):
    async def respond(client, request, **kwargs):
        return httpx2.Response(
            200,
            request=request,
            headers={"Retry-After": "3"},
            json={"error": {"code": code, "message": "Rejected " + KEY}, "error_type": kind},
        )

    with (
        patch.dict(os.environ, SETUPS["openrouter"][0], clear=True),
        patch.object(httpx2.AsyncClient, "send", respond),
    ):
        adapter = build("openrouter")
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        with pytest.raises(expected) as caught:
            asyncio.run(adapter.turn(conv))
        assert type(caught.value) is expected
        if expected is ProviderRefusal:
            named = "401" if kind else code
            assert named in str(caught.value) and "Rejected [redacted]" in str(caught.value)
        else:
            assert str(caught.value) == "Rejected [redacted]"
        if expected is RetryableError:
            assert caught.value.retry_after == 3
