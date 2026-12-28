# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find whether the value of an answer occurs in tool results or stored events."""

import contextlib
import json
import re
from collections.abc import Iterator
from datetime import datetime
from fractions import Fraction
from ipaddress import ip_address

from .values import normalize, normalize_item, unwrap


def leaves(data: object) -> Iterator[object]:
    """Yield each single value inside nested data.

    Unwrap $untrusted values, and look inside strings that hold JSON.
    """
    pending = [data]
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            with contextlib.suppress(ValueError):
                item = unwrap(item)
        if isinstance(item, str) and item.lstrip().startswith(("{", "[")):
            try:
                pending.append(json.loads(item))
                continue
            except (ValueError, RecursionError):
                pass
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list | tuple):
            pending.extend(item)
        elif isinstance(item, datetime):
            yield item.isoformat()
        elif item is not None:
            yield item


def instant(value: object) -> Fraction:
    """Return a time as exact seconds since 1970.

    An integer counts milliseconds, and a string holds an ISO 8601 time. Raise ValueError for
    anything else.
    """
    if type(value) is int:
        return Fraction(value, 1000)
    stamp = str(normalize("timestamp", value))
    whole, _, fraction = stamp[:-1].partition(".")
    delta = datetime.fromisoformat(whole) - datetime(1970, 1, 1)
    return Fraction(delta.days * 86400 + delta.seconds) + Fraction("0." + fraction)


def resolution(text: str | None) -> Fraction:
    """Return a duration such as 1s or 5m in seconds.

    Raise ValueError if it is not positive or its unit is unknown.
    """
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(ns|us|ms|s|m|h|d)", text or "")
    if not match or Fraction(match[1]) <= 0:
        raise ValueError("Supply a positive time_resolution in ns, us, ms, s, m, h or d.")
    units: dict[str, int | Fraction] = {
        "ns": Fraction(1, 10**9),
        "us": Fraction(1, 10**6),
        "ms": Fraction(1, 1000),
        "s": 1,
        "m": 60,
        "h": 3600,
        "d": 86400,
    }
    return Fraction(match[1]) * units[match[2]]


def address(text: str) -> bool:
    """Return whether the text is an IP address."""
    try:
        ip_address(text)
    except ValueError:
        return False
    return True


def occurs(value: str, kind: str, data: object, tolerance: Fraction | None = None) -> bool:
    """Return whether the value of an answer occurs in the data.

    A timestamp must be less than `tolerance` seconds away. Other values ignore case and match part
    of a string or a whole number. Raise ValueError if a timestamp has no tolerance or the value
    does not fit its kind.
    """
    if kind == "timestamp":
        if tolerance is None:
            raise ValueError(
                'A timestamp needs time_resolution. Add it to the question, such as "1s".'
            )
        target = instant(value)
        for leaf in leaves(data):
            try:
                if abs(instant(leaf) - target) < tolerance:
                    return True
            except ValueError:
                continue
        return False
    key = normalize_item(kind, value).casefold()
    # Only address conversion can produce a match beyond a stripped,
    # case-insensitive substring of the original string.
    check_ip = kind in {"ip_set", "ordered_list"} and address(key)
    for leaf in leaves(data):
        if isinstance(leaf, str):
            if key in leaf.casefold():
                return True
            if check_ip and ":" in leaf:
                try:
                    if normalize_item(kind, leaf).casefold() == key:
                        return True
                except ValueError:
                    continue
        elif str(leaf).casefold() == key:
            return True
    return False
