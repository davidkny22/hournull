# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise provider billing errors through registered adapters."""

import asyncio
import os
from unittest.mock import patch

import httpx2
import pytest

from hournull.models import ProviderError, ProviderRefusal, RetryableError

from .test_setup import KEY, SETUPS, build


def reject(route, status, error):
    """Return the error that a rejected request raises. Check that it hides the login."""

    async def respond(client, request, **kwargs):
        body = {"type": "error", "error": error}
        return httpx2.Response(status, request=request, json=body)

    with (
        patch.dict(os.environ, SETUPS[route][0], clear=True),
        patch.object(httpx2.AsyncClient, "send", respond),
    ):
        adapter = build(route)
        conv = adapter.new_conversation("system", [])
        adapter.add_question(conv, "question")
        before = conv.copy()
        with pytest.raises(ProviderError) as caught:
            asyncio.run(asyncio.wait_for(adapter.turn(conv), 10))
        assert conv == before
        assert KEY not in str(caught.value)
        return caught.value


# https://platform.claude.com/docs/en/api/errors
# https://platform.claude.com/docs/en/api/rate-limits
# The SDK maps contract_spend_limit_reached to the same 429 error shape.
@pytest.mark.parametrize(
    "code,workspace",
    [
        ("enforced_spend_limit_reached", False),
        ("contract_spend_limit_reached", False),
        (None, False),
        (None, True),
    ],
)
def test_anthropic_spending(code, workspace):
    scope = "workspace " if workspace else ""
    error = (
        {
            "type": "rate_limit_error",
            "message": "You have reached your API usage limits: ...",
            "details": {"error_code": code},
        }
        if code
        else {
            "type": "invalid_request_error",
            "message": f"You have reached your specified {scope}API usage limits.",
        }
    )
    failure = reject("anthropic", 429 if code else 400, error)
    assert type(failure) is ProviderRefusal
    assert "spending limit" in str(failure).lower()


@pytest.mark.parametrize(
    "status,kind,message,expected",
    [
        (400, "invalid_request_error", "prompt is too long", ProviderError),
        (
            400,
            "invalid_request_error",
            "Quoted: You have reached your specified limit.",
            ProviderError,
        ),
        (400, "other", "You have reached your specified limit.", ProviderError),
        (429, "invalid_request_error", "You have reached your specified limit.", RetryableError),
        (429, "rate_limit_error", "You have reached your API usage limits: ...", RetryableError),
    ],
)
def test_other_errors(status, kind, message, expected):
    failure = reject("anthropic", status, {"type": kind, "message": message})
    assert type(failure) is expected


# https://developers.openai.com/api/docs/guides/error-codes
# https://docs.z.ai/api-reference/api-code
# https://www.alibabacloud.com/help/en/model-studio/error-code
# https://aistudio.google.com/docs/api-errors
@pytest.mark.parametrize(
    "route,status,codes",
    [
        (
            "openai",
            429,
            [
                "credit_balance_exhausted",
                "organization_spend_limit_exceeded",
                "project_spend_limit_exceeded",
                "api_key_spend_limit_exceeded",
                "organization_usage_limit_exceeded",
            ],
        ),
        ("glm", 429, ["1113", "1308", "1310", "1316", "1317", "1318", "1319", "1320", "1321"]),
        ("qwen", 429, ["BudgetLimitExceeded", "PrepaidBillOverdue", "PostpaidBillOverdue"]),
        ("qwen", 400, ["Arrearage", "isv.OUT_OF_SERVICE"]),
        ("google", 429, ["quota_exceeded"]),
    ],
)
def test_account_limits(route, status, codes):
    missed = []
    for code in codes:
        error = reject(route, status, {"code": code, "message": "Rejected"})
        if type(error) is not ProviderRefusal:
            missed.append(code)
    assert not missed


@pytest.mark.parametrize(
    "route,code",
    [
        ("openai", "slow_down"),
        ("glm", "1302"),
        ("google", "rate_limit_exceeded"),
        ("qwen", "Throttling.ResourceExhausted"),
    ],
)
def test_temporary_limits(route, code):
    error = reject(route, 429, {"code": code, "message": "Too many requests"})
    assert type(error) is RetryableError
