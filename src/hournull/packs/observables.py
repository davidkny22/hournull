# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build index keys without changing the recorded values."""

import ipaddress
import re
from functools import lru_cache

from .fields import lookup, parts_of
from .loading import COLUMNS
from .model import ConvertedEvent


@lru_cache
def _address(value: str) -> str | None:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return addr.compressed


def canonical(kind: str, value: object) -> str | None:
    """Return a value in the form that its index column uses, or None when it does not fit."""
    if not isinstance(value, str):
        return None
    if kind == "ip":
        # Bound cache keys by the longest mixed IPv6 and dotted IPv4 notation.
        if len(value) > len("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255") or "%" in value:
            return None
        return _address(value)
    if kind == "hex":
        return value.lower() if re.fullmatch("[0-9a-fA-F]+", value) else None
    if kind == "identity":
        return value.casefold().strip()
    if kind == "hostname":
        return value.casefold().rstrip(".")
    return value


def partial(kind: str | None, value: str) -> str:
    """Fold a fragment without stripping spaces or trailing dots."""
    if kind in ("identity", "hostname"):
        return value.casefold()
    if kind == "ip" or (kind == "hex" and canonical(kind, value) is not None):
        return value.lower()
    return value


def observe(event: ConvertedEvent, columns: dict[str, str]) -> None:
    """Fill the index columns of an event, in place, from the paths given for them."""
    event.observables = dict.fromkeys(COLUMNS)
    event.observed = {}
    for name, path in columns.items():
        key = canonical(COLUMNS[name], lookup(event.event, parts_of(path)))
        if key is not None:
            event.observables[name] = key
            event.observed[name] = path
