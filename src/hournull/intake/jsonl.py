# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read one JSON object per nonblank line."""

from collections.abc import Iterator
from typing import BinaryIO

from hournull.config.schema import Table

from .contract import RawRecord
from .decoding import decode_json, lines, preview


class JsonLines:
    """Read a file that holds one JSON object per line."""

    name = "jsonl"

    def __init__(self, table: Table):
        pass

    def sniff(self, head: bytes) -> bool:
        """Return whether the first character that is not whitespace opens a JSON object."""
        return preview(head).lstrip(" \r\n\t").startswith("{")

    def records(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """Yield a record for each nonblank line. A line without a JSON object is malformed."""
        for number, line in enumerate(lines(stream), 1):
            if not line.strip(" \r\n\t"):
                continue
            try:
                value = decode_json(line)
            except (ValueError, RecursionError):
                yield RawRecord("", None, number, None, "The JSON line is invalid.", None)
                continue
            if isinstance(value, dict):
                yield RawRecord(value, None, number, None, None, None)
            else:
                yield RawRecord("", None, number, None, "The JSON line is not an object.", None)
