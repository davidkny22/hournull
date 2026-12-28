# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Apply field operations in declaration order."""

import ipaddress
import math
from typing import Any

from .fields import text
from .model import Operation


def _string(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError
    return value


def lower(value: Any) -> str:
    """Return the text in lowercase. Raise ValueError when the value is not text."""
    return _string(value).lower()


def upper(value: Any) -> str:
    """Return the text in uppercase. Raise ValueError when the value is not text."""
    return _string(value).upper()


def strip(value: Any) -> str:
    """Return the text without surrounding whitespace. Raise ValueError when it is not text."""
    return _string(value).strip()


def short_host(value: Any) -> str:
    """Return a host name up to its first dot, or an IP address unchanged.

    Raise ValueError when the value is not text.
    """
    host = _string(value)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host.partition(".")[0]
    return host


def _authority(value: Any) -> tuple[str, str | None]:
    raw = _string(value)
    if raw.startswith("["):
        host, bracket, tail = raw[1:].partition("]")
        if bracket and not tail:
            return host, None
        if not bracket or not tail.startswith(":"):
            return raw, None
        port = tail[1:]
    elif raw.count(":") == 1:
        host, _, port = raw.partition(":")
    else:
        return raw, None
    if not port:
        return host, None
    return (host, port) if port.isascii() and port.isdecimal() else (raw, None)


def url_host(value: Any) -> str:
    """Return the host of a value such as web-1:8080. Raise ValueError when it is not text."""
    return _authority(value)[0]


def url_port(value: Any) -> int | None:
    """Return the port of a value such as web-1:8080, or None.

    Raise ValueError when the value is not text.
    """
    port = _authority(value)[1]
    return int(port) if port else None


def account_name(value: Any) -> str | None:
    """Return the name in a Windows account, or None for an empty one, a hyphen or N/A.

    Raise ValueError when the value is not text.
    """
    raw = _string(value)
    name = raw.partition("\\")[2] if raw.count("\\") == 1 else raw
    return None if name in ("", "-", "N/A") else name


def account_domain(value: Any) -> str | None:
    """Return the domain in a Windows account, or None. Raise ValueError when it is not text."""
    raw = _string(value)
    if raw.count("\\") != 1 or account_name(raw) is None:
        return None
    return raw.partition("\\")[0] or None


def integer(value: Any) -> int:
    """Return a whole number, also from decimal text. Raise ValueError for anything else."""
    if type(value) is int:
        return value
    raw = _string(value)
    digits = raw.removeprefix("-")
    if not digits.isascii() or not digits.isdecimal():
        raise ValueError
    return int(raw)


def floating(value: Any) -> float:
    """Return a finite float. Raise OverflowError for oversized integers and ValueError for other
    invalid inputs.
    """
    if type(value) not in (str, int, float):
        raise ValueError
    number = float(value)
    if not math.isfinite(number):
        raise ValueError
    return number


def split(value: Any, separator: str) -> list[str]:
    """Split the text at each separator. Raise ValueError when the value is not text."""
    return _string(value).split(separator)


def index(value: Any, n: int) -> Any:
    """Return one element of a list or text, or None when it is out of range.

    A negative index counts from the end. Raise ValueError for any other value.
    """
    if not isinstance(value, list | str):
        raise ValueError
    return value[n] if -len(value) <= n < len(value) else None


def map_values(value: Any, table: dict[Any, Any]) -> Any:
    """Return the replacement that the table gives, or the value itself. Keys compare as text."""
    key = text(value)
    for candidate, replacement in table.items():
        if text(candidate) == key:
            return replacement
    return value


def default(value: Any, fallback: Any) -> Any:
    """Return the fallback when the value is None."""
    return fallback if value is None else value


_SIMPLE = {
    "url_host": url_host,
    "url_port": url_port,
    "account_name": account_name,
    "account_domain": account_domain,
    "lower": lower,
    "upper": upper,
    "strip": strip,
    "short_host": short_host,
    "int": integer,
    "float": floating,
}


def transform(value: Any, steps: tuple[Operation, ...]) -> Any:
    """Apply the steps in order and return the result.

    None passes through every step except default. Raise ValueError when a step fails.
    """
    try:
        for name, arg in steps:
            if name == "default":
                value = default(value, arg)
            elif value is not None:
                if name == "index":
                    value = index(value, arg)
                elif name == "split":
                    value = split(value, arg)
                elif name == "map_values":
                    value = map_values(value, arg)
                else:
                    value = _SIMPLE[name](value)
        return value
    except (ValueError, TypeError, OverflowError):
        pass
    raise ValueError("The field transform failed.")
