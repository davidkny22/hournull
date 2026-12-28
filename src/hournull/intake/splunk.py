# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read Splunk export rows and retain their source metadata."""

import re
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from hournull.config.schema import Table

from .contract import ExportInfo, RawRecord
from .decoding import lines, parse, preview
from .streams import HEAD_SIZE

_NAMES = frozenset(("preview", "offset", "lastrow", "result"))


def _export_row(row: dict[str, object]) -> bool:
    return ("result" in row or "lastrow" in row) and _NAMES.issuperset(row)


with Path(__file__).with_name("zones.toml").open("rb") as file:
    _zones = tomllib.load(file)


def _time(value: str | None) -> str | None:
    from hournull.packs.times import iso8601

    if not value:
        return None
    match = re.search(r"([A-Za-z]+|[+-]\d\d:?\d\d)$", value)
    if not match:
        return None
    zone = match[1].upper()
    offset = _zones.get(zone, zone)
    try:
        instant = iso8601(value[: match.start()].rstrip() + offset)
    except ValueError:
        return None
    return instant.isoformat() if instant.tzinfo is not None else None


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None


class Splunk:
    """Read a Splunk JSON export, which holds one row per line."""

    name = "splunk-json-export"

    def __init__(self, table: Table):
        pass

    def sniff(self, head: bytes) -> bool:
        """Return whether the first line is a row of a Splunk export."""
        first, newline, _ = preview(head).lstrip(" \r\n\t").partition("\n")
        try:
            row = parse(first)
        except (ValueError, RecursionError):
            # The first line can be longer than the head. Its first key must then show what it is.
            return (
                len(head) == HEAD_SIZE
                and not newline
                and bool(
                    re.match(r'\{\s*"(?:preview|offset|lastrow)"\s*:|\{\s*"result"\s*:\s*\{', first)
                )
            )
        return isinstance(row, dict) and _export_row(row)

    def records(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """Yield each export record with its source type, time, host and source.

        Decode raw text that starts with an opening brace as JSON. If the first object is not an
        export row, read the file as one JSON object per nonblank line.
        """
        export_file: bool | None = None
        for number, line in enumerate(lines(stream), 1):
            if not line.strip(" \r\n\t"):
                continue
            export = None
            kind = None
            try:
                row = parse(line)
                if not isinstance(row, dict):
                    raise ValueError
                if export_file is None:
                    export_file = _export_row(row)
                if not export_file:
                    yield RawRecord(row, None, number, None, None, None)
                    continue
                if not _export_row(row):
                    raise ValueError
                if "lastrow" in row and "result" not in row:
                    continue
                result = row.get("result")
                if not isinstance(result, dict):
                    raise ValueError
                kind = _text(result.get("sourcetype"))
                export = ExportInfo(
                    _time(_text(result.get("_time"))),
                    _text(result.get("host")),
                    _text(result.get("source")),
                )
                raw = result.get("_raw")
                if not isinstance(raw, str):
                    raise ValueError
                payload = parse(raw) if raw.startswith("{") else raw
            except (ValueError, RecursionError):
                yield RawRecord("", kind, number, None, "The Splunk record is invalid.", export)
            else:
                yield RawRecord(payload, kind, number, None, None, export)
