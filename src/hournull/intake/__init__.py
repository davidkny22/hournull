# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Select a registered reader and stream records from a file."""

import re
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import cast

from hournull.config.schema import Components
from hournull.plugins import Registry

from .contract import EnvelopeReader, ExportInfo, RawRecord
from .decoding import decode_json, preview
from .streams import HEAD_SIZE, open_stream

__all__ = ["EnvelopeReader", "ExportInfo", "RawRecord", "open_records"]

# Names such as eve.json, alerts.json.1.gz and eve.jsonl-20260131, but not web.json.log.
_JSON_NAME = re.compile(r"\.(json|jsonl|ndjson)([.-]\d+)*(\.gz)?$", re.IGNORECASE)


class ReaderError(Exception):
    """A reader could not start with its configuration."""


def _choose(
    head: bytes, names: Iterable[str], registry: Registry, components: Components
) -> tuple[str, EnvelopeReader] | None:
    """Return the name and the first of these readers that recognizes a file by its first bytes.

    Raise ReaderError when a reader cannot start.
    """
    for name in names:
        try:
            reader = cast(EnvelopeReader, registry.build("readers", name, components))
        except Exception:
            raise ReaderError(
                f"Reader {name!a} could not start. Check [components.readers.{name}]."
            ) from None
        if reader.sniff(head):
            return name, reader
    return None


def _whole_object(line: bytes) -> bool:
    """Return whether a line is one JSON object. An object without its start never is."""
    try:
        return isinstance(decode_json(preview(line)), dict)
    except (ValueError, RecursionError):
        return False


@contextmanager
def open_records(
    path: Path,
    components: Components | None = None,
    *,
    registry: Registry | None = None,
    observe: Callable[[bytes], None] | None = None,
) -> Iterator[tuple[EnvelopeReader, Iterator[RawRecord]]]:
    """Open a log file and give the reader that recognizes it and an iterator of its records.

    observe receives each decompressed byte once when the iterator runs to its end. Raise
    ReaderError when a reader cannot start and ValueError when none recognizes the file.
    """
    registry = registry or Registry()
    with open_stream(path, observe) as (head, stream):
        chosen = _choose(head, registry.names("readers"), registry, components or {})
        if chosen is None:
            raise ValueError(
                f"{path}: No reader recognizes the file format. "
                "Supply JSON or text, plain or compressed with gzip."
            )
        name, reader = chosen
        doubtful = False
        if name in ("text-lines", "jsonl") and _JSON_NAME.search(path.name):
            # A rotation can cut off the start of the first line. What is left of a row of an export
            # can look like a JSON line. An attacker can write lines of JSON into a text log, so the
            # name of the file and every other line that is visible here have to fit. That is no
            # proof, so the records count as doubtful.
            first, _, rest = head.lstrip().partition(b"\n")
            by_line = ("splunk-json-export", "jsonl")
            fits = all(line.lstrip()[:1] in (b"{", b"") for line in rest.splitlines())
            if fits and not _whole_object(first):
                again = _choose(rest, by_line, registry, components or {})
                doubtful = again is not None
                name, reader = again or chosen

        def records() -> Iterator[RawRecord]:
            for record in reader.records(stream):
                if doubtful:
                    record.doubtful = True
                yield record
            # A reader can stop before the end. Read the rest so that gzip checks its checksum and
            # observe sees every byte.
            while stream.read(HEAD_SIZE):
                pass

        yield reader, records()
