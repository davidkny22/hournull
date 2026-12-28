# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Track open minutes individually and skip finished time spans."""

import os
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass, field

from hournull.cli import CommandError
from hournull.config.schema import Source

from ..journal import Record
from .client import MINUTE

SETTINGS = ("index", "time_field", "dataset")


class Changed(CommandError):
    """The settings of a source conflict with the journal."""


@dataclass
class History:
    """The open minutes of a source with their record counts, and its finished spans."""

    counts: dict[int, int] = field(default_factory=dict)
    finished: list[tuple[int, int]] = field(default_factory=list)

    def close(self, start: int, end: int) -> None:
        """Mark a span as finished and join it with the spans it touches."""
        i = bisect_left(self.finished, (start,))
        if i and self.finished[i - 1][1] >= start:
            i -= 1
        j = i
        while j < len(self.finished) and self.finished[j][0] <= end:
            left, right = self.finished[j]
            start, end = min(left, start), max(right, end)
            j += 1
        self.finished[i:j] = [(start, end)]

    def apply(self, record: Record) -> None:
        """Add the minutes of one journal record."""
        for minute in record.get("slices", []):
            self.counts[minute] = 0
        for key, count in record.get("counts", {}).items():
            self.counts[int(key)] = count
        for minute in record.get("finished", []):
            self.close(minute, minute + MINUTE)
            self.counts.pop(minute, None)
        for start, end in record.get("completed", []):
            self.close(start, end)

    def minutes(self, start: int, end: int) -> Iterator[int]:
        """Yield the open minutes before start, then every unfinished minute from start to end."""
        earlier = sorted(m for m in self.counts if m < start)
        spans = tuple(self.finished)
        yield from earlier
        for left, right in spans:
            if left >= end:
                break
            yield from range(start, left, MINUTE)
            start = max(start, right)
        yield from range(start, end, MINUTE)


def check(records: list[Record], name: str, source: Source) -> None:
    """Raise Changed when the settings of a source conflict with the journal."""
    found = False
    for record in reversed(records):
        other = record.get("source")
        if other == name:
            if not found:
                for setting in SETTINGS:
                    if record[setting] != getattr(source, setting):
                        raise Changed(
                            f"Source {name!a} changed {setting}. Use a new source name and "
                            "a dataset no other source feeds, or drop the original dataset first."
                        )
                found = True
        elif other and (
            record["dataset"] == source.dataset or os.path.normcase(other) == os.path.normcase(name)
        ):
            raise Changed(
                f"Source {name!a} needs a distinct name and a dataset no other source feeds."
            )


def history(records: list[Record], name: str, source: Source) -> History:
    """Return the history of a source from the journal.

    Raise Changed when the settings of the source conflict with the journal.
    """
    check(records, name, source)
    state = History()
    for record in records:
        if record.get("source") == name:
            state.apply(record)
    return state
