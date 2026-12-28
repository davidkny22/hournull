# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read text logs with optional W3C directives."""

import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from hournull.config.schema import Table

from .contract import RawRecord
from .decoding import lines

with Path(__file__).with_name("signatures.toml").open("rb") as file:
    _SIGNATURES = tuple(bytes.fromhex(value) for value in tomllib.load(file).values())


class TextLines:
    """Read a text file with one record per line."""

    name = "text-lines"

    def __init__(self, table: Table):
        pass

    def sniff(self, head: bytes) -> bool:
        """Return whether the file starts with none of the signatures in signatures.toml."""
        return not head.startswith(_SIGNATURES)

    def records(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """Yield each line that is neither blank nor a W3C directive.

        Each record carries the last #Fields line above it.
        """
        fields = None
        for number, line in enumerate(lines(stream), 1):
            if not line.strip(" \t\n"):
                continue
            if line.startswith(
                (
                    "#Version:",
                    "#Fields:",
                    "#Software:",
                    "#Start-Date:",
                    "#End-Date:",
                    "#Date:",
                    "#Remark:",
                )
            ):
                if line.startswith("#Fields:"):
                    fields = line.removesuffix("\n")
                continue
            yield RawRecord(line.removesuffix("\n"), None, number, fields, None, None)
