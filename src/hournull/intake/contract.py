# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Public interface for log file readers."""

from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO, Protocol


@dataclass
class ExportInfo:
    """What a Splunk export says about a record: its time in ISO 8601, its host and its source."""

    time: str | None
    host: str | None
    source: str | None


@dataclass
class RawRecord:
    """One record as a reader found it, before a pack converts it.

    payload is a JSON object or the text of the record. source_line counts from 1. w3c_fields is the
    last #Fields line above the record. malformed is the reason why the record cannot be read, or
    None. doubtful is True when the file may be another log than it seems. No text of the record is
    trusted then, whatever the pack says.
    """

    payload: dict[str, object] | str
    splunk_sourcetype: str | None
    source_line: int
    w3c_fields: str | None
    malformed: str | None
    export: ExportInfo | None
    doubtful: bool = False


class EnvelopeReader(Protocol):
    """Read the records of one file format. name appears in messages and in hournull.toml."""

    name: str

    def sniff(self, head: bytes) -> bool:
        """Return whether this reader can read a file that starts with these decompressed bytes."""
        ...

    def records(self, stream: BinaryIO) -> Iterator[RawRecord]:
        """Yield every record, and give the reason in malformed for one that cannot be read."""
        ...
