# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Identify SQL values that need an untrusted envelope."""

from datetime import date, time
from decimal import Decimal
from ipaddress import ip_address
from typing import Any
from uuid import UUID


def needs_envelope(value: Any) -> bool:
    """Return whether a SQL value could hold text from a log.

    Numbers, dates, UUIDs and plain IP addresses cannot.
    """
    if value is None or isinstance(value, int | float | Decimal | UUID | date | time):
        return False
    # Bound the parser before it can quote an entire invalid cell in an error.
    longest = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
    if isinstance(value, str) and len(value) <= len(longest) and "%" not in value:
        try:
            ip_address(value)
        except ValueError:
            pass
        else:
            return False
    return True
