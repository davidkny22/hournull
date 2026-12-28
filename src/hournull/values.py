# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read answers and reference results in the same canonical form."""

import re
from datetime import UTC, datetime
from ipaddress import IPv6Address, ip_address

SETS = {"ip_set", "identity_set", "host_set", "value_set"}
TYPES = SETS | {"ordered_list", "count", "timestamp", "boolean"}
type Value = list[str] | str | int | bool


def unwrap(value: object) -> object:
    """Return the text inside a $untrusted wrapper, or any other value unchanged.

    Raise ValueError if the wrapper is malformed.
    """
    if not isinstance(value, dict) or value.keys() != {"$untrusted"}:
        return value
    body = value["$untrusted"]
    if isinstance(body, dict) and body.keys() <= {
        "value",
        "chars",
        "shortened",
        "annotation",
        "next_offset",
    }:
        text, size, short = body.get("value"), body.get("chars"), body.get("shortened")
        offset = body.get("next_offset")
        if not isinstance(text, str) or not isinstance(body.get("annotation", ""), str):
            raise ValueError("The untrusted envelope is malformed.")
        if body.keys() <= {"value", "annotation"}:
            return text
        if (
            type(size) is int
            and type(short) is bool
            and (
                (type(offset) is int and len(text) <= offset < size and short)
                or (offset is None and not short and size >= len(text))
                if "next_offset" in body
                else short and size > len(text)
            )
        ):
            return text
    raise ValueError("The untrusted envelope is malformed.")


def normalize_item(kind: str, value: object) -> str:
    """Return one item of an answer in the form used to compare it.

    Raise ValueError if the item is not text, or if an ip_set holds something that is not an IP
    address.
    """
    text = unwrap(value)
    if not isinstance(text, str):
        raise ValueError("Each item must be a string.")
    text = text.strip()
    if kind in {"host_set", "ordered_list"}:
        # A dot can hide more whitespace, or another dot.
        end = len(text)
        while end and (text[end - 1] == "." or text[end - 1].isspace()):
            end -= 1
        text = text[:end]
    if kind in {"ip_set", "ordered_list"}:
        try:
            address = ip_address(text)
        except ValueError:
            if kind == "ip_set":
                raise ValueError(
                    "An item is not an IP address. Use only IPv4 or IPv6 addresses."
                ) from None
        else:
            if isinstance(address, IPv6Address) and address.ipv4_mapped:
                return address.ipv4_mapped.compressed
            return address.compressed
    if kind in {"host_set", "ordered_list"}:
        return text.casefold()
    if kind == "identity_set":
        return text.casefold()
    if len(text) in {32, 40, 64, 128} and re.fullmatch("[0-9a-fA-F]+", text):
        return text.lower()
    return text


def normalize(answer_type: str, value: object) -> Value:
    """Return an answer in the form used to compare it.

    A set loses its order and duplicates, and a time becomes UTC. Raise ValueError if the value
    does not fit the answer type.
    """
    value = unwrap(value)
    if answer_type in SETS | {"ordered_list"} and isinstance(value, list):
        items = [normalize_item(answer_type, item) for item in value]
        return sorted(set(items)) if answer_type in SETS else items
    if answer_type == "count" and type(value) is int:
        return value
    if answer_type == "boolean" and type(value) is bool:
        return value
    if answer_type == "timestamp" and isinstance(value, str):
        try:
            stamp = datetime.fromisoformat(value)
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=UTC)
            utc = stamp.astimezone(UTC)
            # datetime stores microseconds. Retain finer digits of the same second.
            fraction = re.search(r"[Tt ]\d\d:?\d\d:?\d\d[.,]\d{6}(\d+)", value)
            tail = fraction.group(1).rstrip("0") if fraction else ""
            if tail:
                return utc.replace(tzinfo=None).isoformat(timespec="microseconds") + tail + "Z"
            return utc.isoformat().replace("+00:00", "Z")
        except (ValueError, OverflowError):
            raise ValueError("The timestamp is invalid. Use an ISO 8601 time.") from None
    raise ValueError(
        f"The value does not fit {answer_type!a}. Use a list of strings for a set or an ordered "
        "list, an integer for count, true or false for boolean and text for timestamp."
    )
