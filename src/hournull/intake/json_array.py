# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Stream JSON arrays, including CloudTrail exports."""

import re
from collections.abc import Iterator
from typing import BinaryIO

from hournull.config.schema import Table

from .contract import RawRecord
from .decoding import chunks, decode_json, preview

_SPACE = " \r\t\n"
_OPEN = re.compile(r'[ \r\t\n]*(\{[ \r\t\n]*"Records"[ \r\t\n]*:[ \r\t\n]*)?\[')


class JsonArray:
    """Read an array of JSON objects, alone or as the only field, Records, of an object."""

    name = "json-array"

    def __init__(self, table: Table):
        pass

    def sniff(self, head: bytes) -> bool:
        """Return whether the file starts like such an array."""
        text = preview(head).lstrip(_SPACE)
        if text.startswith("["):
            return text[1:].lstrip(_SPACE).startswith(("{", "]"))
        return text.startswith("{") and text[1:].lstrip(_SPACE).startswith('"Records"')

    def records(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """Yield each element with the line it starts on.

        An element that is not an object is malformed. Invalid JSON gives one malformed record and
        ends the reading.
        """
        blocks = chunks(stream)
        first = next(blocks)
        opening = _OPEN.match(first)
        if not opening:
            yield _bad(1)
            return
        line = 1 + first.count("\n", 0, opening.end())
        suffix = "}" if opening[1] else ""
        block = first[opening.end() :]
        depth = 0
        quoted = escaped = after_comma = False
        start = None
        pieces: list[str] = []
        while True:
            left = 0
            for index, char in enumerate(block):
                if char == "\n":
                    line += 1
                if start is None:
                    if char in _SPACE:
                        left = index + 1
                        continue
                    if char != "]":
                        start = line
                if escaped:
                    escaped = False
                elif quoted and char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = not quoted
                elif quoted:
                    continue
                elif char in "[{":
                    depth += 1
                elif depth and char in "]}":
                    depth -= 1
                elif depth == 0 and char in ",]":
                    if start is not None:
                        pieces.append(block[left:index])
                        try:
                            payload = decode_json("".join(pieces))
                        except (ValueError, RecursionError):
                            yield _bad(start)
                            return
                        if isinstance(payload, dict):
                            yield RawRecord(payload, None, start, None, None, None)
                        else:
                            reason = "The array element is not an object."
                            yield RawRecord("", None, start, None, reason, None)
                        pieces.clear()
                        start = None
                    elif after_comma:
                        yield _bad(line)
                        return
                    if char == "]":
                        for rest in _tail(block[index + 1 :], blocks):
                            for character in rest:
                                if character == "\n":
                                    line += 1
                                if character in _SPACE:
                                    continue
                                if character != suffix:
                                    yield _bad(line)
                                    return
                                suffix = ""
                        if suffix:
                            yield _bad(line)
                        return
                    after_comma = True
                    left = index + 1
            if start is not None:
                pieces.append(block[left:])
            block = next(blocks, "")
            if not block:
                yield _bad(start or line)
                return


def _tail(rest: str, blocks: Iterator[str]) -> Iterator[str]:
    yield rest
    yield from blocks


def _bad(line: int) -> RawRecord:
    return RawRecord(
        "",
        None,
        line,
        None,
        "The JSON array is invalid. hournull stopped parsing it at the error. "
        "Correct the file and import it into an empty dataset.",
        None,
    )
