# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Classify provider diagnostics without quoting a request or login."""

import re
import tomllib
from pathlib import Path

from hournull.models import ProviderRefusal

with Path(__file__).with_name("outages.toml").open("rb") as file:
    OUTAGE = re.compile(r"\b(?:" + "|".join(tomllib.load(file)["patterns"]) + r")\b", re.I)


def status_code(message: str) -> int | None:
    """Return the HTTP status that a message names, or None."""
    match = re.search(r'(?i)\b(?:status\b"?|HTTP\b|API Error:)\s*:?\s*"?(\d{3})\b', message)
    return int(match[1]) if match else None


def refusal(message: str, status: int | None = None) -> None:
    """Raise ProviderRefusal if the message blames the login, the model or the account.

    status is the HTTP status. If it is None, look for one in the message.
    """
    text = message.casefold().replace("_", " ").replace("\u2019", "'")
    if status is None:
        status = status_code(message)
    if status in (401, 402, 403, 404):
        reason = {
            401: "refused the login (HTTP 401). Sign in to the agent's program again.",
            402: "requires payment (HTTP 402). Check the billing of the provider account.",
            403: "denied access (HTTP 403). Check that the account may use the model in --model.",
            404: "could not find the model (HTTP 404). Check the name in --model.",
        }[status]
        raise ProviderRefusal(f"The provider {reason}")
    if re.search(
        r"not logged in|authentication failed|unauthorized|please run /login|"
        r"oauth org not allowed|cloud credential error|invalid api key|sign in again",
        text,
    ):
        raise ProviderRefusal("The provider refused the login. Sign in again.")
    if re.search(
        r"insufficient quota|quota.{0,32}(?:exceeded|exhausted|used up)|"
        r"exceeded.{0,24}quota|out of credits|credit balance is too low|"
        r"billing error|account on hold|insufficient credits|"
        r"\b(?:out of usage credits|usage credits ran out)\b",
        text,
    ):
        raise ProviderRefusal(
            "The account has exhausted its quota or credit. "
            "Add credit or raise the quota in the provider account."
        )
    if re.search(
        r"\b(?:account is on hold|organization has been disabled|"
        r"usage is paused for your organization)\b",
        text,
    ):
        raise ProviderRefusal(
            "The provider suspended the account or its organization. "
            "Ask the provider or the owner of the organization to restore access."
        )
    if "possible cybersecurity risk" in text or "cyber policy" in text:
        raise ProviderRefusal(
            "The provider's cybersecurity safeguards limited access. "
            "Ask the provider to restore it before you run more questions."
        )
    if re.search(
        r"(?:usage|spend|weekly|session|plan) limit|hit your (?!rate )(?:\w+ )?limit|"
        r"\b(?:hit your spend cap|hit your team's shared budget|"
        r"this request exceeds your group's budget)\b|"
        r"to use codex with your chatgpt plan, upgrade",
        text,
    ):
        raise ProviderRefusal(
            "The account has reached its usage limit. "
            "Wait until the limit resets, or raise it in the provider account."
        )
    if "model not found" in text or "model does not exist" in text:
        raise ProviderRefusal("The provider does not offer this model. Check the name in --model.")
