# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Classify provider refusals and retry hints consistently across transports."""

import re
import tomllib
from collections.abc import Mapping
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from math import isfinite
from pathlib import Path

from . import ProviderError, ProviderRefusal, RetryableError

with Path(__file__).with_name("providers.toml").open("rb") as stream:
    _routes = tomllib.load(stream)
_FILTER_CODES = tuple(r["filter_code"] for r in _routes.values() if "filter_code" in r)
_FILTER_TYPES = tuple(r["filter_type"] for r in _routes.values() if "filter_type" in r)


def _filtered(error: dict[str, object]) -> bool:
    """Return whether the provider's content filter blocked the request."""
    code = str(error.get("code"))
    if code in _FILTER_CODES or error.get("type") in _FILTER_TYPES:
        return True
    message = error.get("message")
    return (
        code == _routes["openai"]["flagged_prompt_code"]
        and isinstance(message, str)
        and re.search(r"\bflagged\b", message, re.I) is not None
    )


def retry_after(headers: Mapping[str, str]) -> float | None:
    """Return the seconds that the headers ask the client to wait, or None."""
    for name, divisor in (("retry-after-ms", 1000), ("retry-after", 1)):
        raw = headers.get(name)
        if raw is None:
            continue
        try:
            seconds = float(raw) / divisor
        except ValueError:
            if name != "retry-after":
                continue
            try:
                date = parsedate_to_datetime(raw)
                seconds = max(0.0, (date - datetime.now(UTC)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                continue
        if isfinite(seconds) and seconds >= 0:
            return seconds
    return None


def _account_limit(status: int, error: dict[str, object]) -> str | None:
    """Return why the account cannot go on, or None if its limits are not the reason."""
    details = error.get("details")
    detail = details.get("error_code") if isinstance(details, dict) else None
    code = error.get("code")
    message = error.get("message")
    if (
        status == 400
        and error.get("type") == "invalid_request_error"
        and not code
        and not detail
        and isinstance(message, str)
        and message.startswith("You have reached your specified")
    ):
        return (
            "The provider account reached its spending limit. Raise it in the provider's console."
        )
    if status == 400 and code in ("Arrearage", "isv.OUT_OF_SERVICE"):
        return (
            "The provider suspended the account for an unpaid balance. "
            "Pay it in the provider's console."
        )
    if status != 429:
        return None
    if detail in ("enforced_spend_limit_reached", "contract_spend_limit_reached") or code in (
        "organization_spend_limit_exceeded",
        "project_spend_limit_exceeded",
        "api_key_spend_limit_exceeded",
        "BudgetLimitExceeded",
        "1318",
        "1319",
        "1320",
        "1321",
    ):
        return (
            "The provider account reached its spending limit. Raise it in the provider's console."
        )
    if code in ("credit_balance_exhausted", "1113", "1316", "1317"):
        return "The provider account has insufficient credit. Add credit in its console."
    if code in ("organization_usage_limit_exceeded", "quota_exceeded", "1308", "1310"):
        return (
            "The provider account has exhausted its usage quota. "
            "Wait until the quota resets, or raise it in the provider's console."
        )
    if code in ("PrepaidBillOverdue", "PostpaidBillOverdue"):
        return "The provider account has an overdue bill. Pay it in the provider's console."
    return None


def failure(status: int, reason: str, headers: Mapping[str, str], body: object) -> ProviderError:
    """Return the error for a failed request, without raising it.

    The class of the error says whether to try again, stop the run or go on. reason is the
    provider's explanation without credentials, and body the decoded reply.
    """
    error = body.get("error", body) if isinstance(body, dict) else {}
    if isinstance(error, dict) and (limit := _account_limit(status, error)):
        return ProviderRefusal(f"The request failed with HTTP {status}. {limit}")
    # OpenAI uses this code for a limit on the whole account. More questions can extend the limit.
    if isinstance(error, dict) and error.get("code") == "cyber_policy":
        return ProviderRefusal(
            "The provider's cybersecurity safeguards limited access "
            f"(HTTP {status}, cyber_policy). "
            "Ask the provider to restore it before you run more questions."
        )
    if isinstance(error, dict) and any(
        error.get(k) in ("insufficient_quota", "quota_exhausted", "billing_hard_limit_reached")
        for k in ("code", "type")
    ):
        return ProviderRefusal(
            f"The provider account has exhausted its quota (HTTP {status}). "
            "Add credit or raise the quota in the provider's console."
        )
    if status == 401:
        return ProviderRefusal(
            "The provider refused the login (HTTP 401). "
            "Check the API key or the cloud credentials for --provider."
        )
    if status == 402:
        return ProviderRefusal(
            "The provider requires payment (HTTP 402). Check the billing of the provider account."
        )
    if status == 403:
        return ProviderRefusal(
            "The provider denied access to the model (HTTP 403). "
            "Check that the account may use the model in --model."
        )
    if status == 404:
        return ProviderRefusal(
            "The provider could not find the model or endpoint (HTTP 404). "
            "Check the name in --model and the address of the provider."
        )
    if status == 429 or 500 <= status < 600:
        return RetryableError(reason, retry_after=retry_after(headers))
    if isinstance(error, dict) and _filtered(error):
        return ProviderError(f"content_filter ({reason})")
    return ProviderError(reason)


def embedded_error(body: dict[str, object]) -> tuple[int, str]:
    """Return the HTTP status and the message of an error inside a reply with status 200.

    The status stays 200 if the error does not imply another one.
    """
    error = body["error"]
    if not isinstance(error, dict):
        return 200, str(error)
    code = error.get("code")
    if body.get("error_type", error.get("error_type")) == "authentication":
        status = 401
    elif isinstance(code, int) or (isinstance(code, str) and code.isdecimal()):
        status = int(code)
    elif code == "rate_limit_exceeded":
        status = 429
    elif code == "server_error":
        status = 500
    else:
        status = 200
    return status, str(error.get("message") or code or "The provider rejected the request.")


def embedded_failure(
    status: int, reason: str, headers: Mapping[str, str], body: object
) -> ProviderError:
    """Return the error for a reply with status 200 that holds an error.

    Unlike failure, add the provider's explanation to a ProviderRefusal.
    """
    error = failure(status, reason, headers, body)
    if isinstance(error, ProviderRefusal):
        return ProviderRefusal(f"{error} {reason}")
    return error
