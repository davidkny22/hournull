# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Select a registered reader and stream records from a file."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import cast

from hournull.config.schema import Components
from hournull.plugins import Registry

from .contract import EnvelopeReader, ExportInfo, RawRecord
from .streams import HEAD_SIZE, open_stream

__all__ = ["EnvelopeReader", "ExportInfo", "RawRecord", "open_records"]


class ReaderError(Exception):
    """A reader could not start with its configuration."""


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
        for name in registry.names("readers"):
            try:
                reader = cast(EnvelopeReader, registry.build("readers", name, components or {}))
            except Exception:
                raise ReaderError(
                    f"Reader {name!a} could not start. Check [components.readers.{name}]."
                ) from None
            if reader.sniff(head):

                def records(reader: EnvelopeReader = reader) -> Iterator[RawRecord]:
                    yield from reader.records(stream)
                    # A reader can stop before the end. Read the rest so that gzip checks its
                    # checksum and observe sees every byte.
                    while stream.read(HEAD_SIZE):
                        pass

                yield reader, records()
                return
        raise ValueError(
            f"{path}: No reader recognizes the file format. "
            "Supply JSON or text, plain or compressed with gzip."
        )
