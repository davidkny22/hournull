# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Decode log text and preserve hexadecimal byte escapes in JSON strings."""

import codecs
import json
import math
import re
from collections.abc import Iterator
from decimal import Decimal, InvalidOperation
from typing import BinaryIO

from .streams import HEAD_SIZE


def _encoding(prefix: bytes) -> str:
    if prefix.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    return "utf-8-sig"


def preview(head: bytes) -> str:
    """Return the text of a file's first bytes. Invalid bytes become backslash escapes."""
    decoder = codecs.getincrementaldecoder(_encoding(head))("backslashreplace")
    return decoder.decode(head)


def chunks(stream: BinaryIO) -> Iterator[str]:
    """Yield the text of a stream block by block.

    Read UTF-16 when the stream starts with its byte order mark, and UTF-8 otherwise. Invalid bytes
    become backslash escapes.
    """
    block = stream.read(HEAD_SIZE)
    decoder = codecs.getincrementaldecoder(_encoding(block))("backslashreplace")
    while block:
        yield decoder.decode(block)
        block = stream.read(HEAD_SIZE)
    yield decoder.decode(b"", final=True)


def lines(stream: BinaryIO) -> Iterator[str]:
    """Yield the lines of a stream. Each ends in one newline, except a last line that has none."""
    pending: list[str] = []
    for chunk in chunks(stream):
        parts = chunk.split("\n")
        if len(parts) == 1:
            pending.append(chunk)
            continue
        pending.append(parts[0])
        parts[0] = "".join(pending)
        pending = [parts.pop()]
        for part in parts:
            yield part.removesuffix("\r") + "\n"
    if tail := "".join(pending):
        yield tail


def _reject_constant(value: str) -> None:
    raise ValueError("The JSON number is invalid.")


def _decimal(text: str) -> float | str:
    number = float(text)
    try:
        if math.isfinite(number) and Decimal(repr(number)) == Decimal(text):
            return number
    except InvalidOperation:
        pass
    return text


def _integer(text: str) -> int | str:
    # Every integer with at most 15 decimal digits fits in a double's 53 bits.
    if len(text) > 15 and isinstance(_decimal(text), str):
        return text
    return int(text)


def _object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    names = dict(pairs)
    if len(names) == len(pairs):
        return names
    # A later key may itself be called name.1, so a repeated key takes the next unused number.
    result: dict[str, object] = {}
    suffixes: dict[str, int] = {}
    for name, value in pairs:
        if name in result:
            index = suffixes.get(name, 0) + 1
            while f"{name}.{index}" in names:
                index += 1
            suffixes[name] = index
            name = f"{name}.{index}"
        result[name] = value
    return result


_decoder = json.JSONDecoder(
    parse_constant=_reject_constant,
    parse_float=_decimal,
    parse_int=_integer,
    object_pairs_hook=_object,
)
# Match escaped backslashes and whole surrogate pairs first, so that the group holds only
# hexadecimal byte escapes and lone surrogates.
_escape = re.compile(
    r"\\\\|\\u[dD][89aAbB][\da-fA-F]{2}\\u[dD][c-fC-F][\da-fA-F]{2}"
    r"|(\\x[0-9A-Fa-f]{2}|\\u[dD][89a-fA-F][\da-fA-F]{2})",
    re.ASCII,
)


def decode_json(text: str) -> object:
    """Return the value of a JSON text.

    Keep numbers as text if conversion to float and back changes their decimal value.
    A repeated key gets a numbered suffix.
    Hexadecimal byte escapes and lone surrogates stay as text. Raise ValueError for invalid JSON and
    RecursionError for JSON that is nested too deeply.
    """
    if "\\x" in text or "\\ud" in text or "\\uD" in text:
        text = _escape.sub(lambda m: "\\" + m[0] if m[1] else m[0], text)
    return _decoder.decode(text)


def parse(text: str) -> dict[str, object] | str:
    """Return the value of a JSON text that holds an object or a string.

    Raise ValueError for any other text and RecursionError for JSON that is nested too deeply.
    """
    value = decode_json(text)
    if not isinstance(value, (dict, str)):
        raise ValueError("The record must be a JSON object or string.")
    return value
