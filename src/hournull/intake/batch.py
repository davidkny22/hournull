# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Convert records and stage shared partitions without mixing in unfinished files."""

from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass, field
from uuid import UUID

from hournull.config.schema import Config
from hournull.packs import Pack, convert
from hournull.packs.routing import matches
from hournull.plugins import Registry
from hournull.store import DuckDBBackend
from hournull.store.contract import Backend
from hournull.store.writer import EncodedEvent

from . import open_records
from .contents import Fingerprint, Identity
from .contract import RawRecord
from .events import check, identifiers
from .reports import Counts, Report

LIMIT = 50_000
BYTE_LIMIT = 32 * 1024 * 1024

type Entry = tuple[EncodedEvent, Report]


@dataclass
class Buffer:
    """Events that wait to be staged, grouped by pack, and the names and sizes already staged."""

    groups: dict[str, list[Entry]] = field(default_factory=lambda: defaultdict(list))
    count: int = 0
    encoded_bytes: int = 0
    staged: list[str] = field(default_factory=list)
    sizes: Counter[str] = field(default_factory=Counter)

    def merge(self, other: "Buffer") -> None:
        """Add the events, staged names and sizes of another buffer, and empty its groups."""
        for name, items in other.groups.items():
            self.groups[name].extend(items)
        self.count += other.count
        self.encoded_bytes += other.encoded_bytes
        self.staged.extend(other.staged)
        self.sizes.update(other.sizes)
        other.groups.clear()


@dataclass
class Importer:
    """Convert records and stage their events for one dataset.

    When force names a pack, that pack converts every record. When empty_files is a set, it collects
    the files that gave no event to store, so that they are not read again.
    """

    config: Config
    registry: Registry
    backend: Backend
    dataset: str
    packs: tuple[Pack, ...]
    force: str | None
    ids: Iterator[UUID] = field(default_factory=identifiers)
    empty_files: set[Identity] | None = None

    sizes: Counter[str] = field(default_factory=Counter)

    shapes: dict[frozenset[str], frozenset[str]] = field(default_factory=dict)

    def events(self, raw: RawRecord, report: Report) -> Iterator[tuple[str, EncodedEvent]]:
        """Convert and check one record, and yield each accepted event with the name of its pack.

        Every outcome is counted in the report. A record or event that fails is counted, not raised.
        """
        total = report.total
        total.records += 1
        if raw.malformed is not None:
            total.malformed += 1
            count, first = report.malformed.get(raw.malformed, (0, raw.source_line))
            report.malformed[raw.malformed] = count + 1, first
            return
        pack = None
        try:
            pack = next(
                (
                    p
                    for p in self.packs
                    if (p.name == self.force if self.force is not None else matches(p, raw))
                ),
                None,
            )
            if pack is None:
                total.unmatched += 1
                return
            result = convert(raw, (pack,), force=pack.name)
        except Exception:
            counts = report.packs.setdefault(pack.name, Counts()) if pack else Counts()
            counts.records += 1
            for group in (total, counts):
                group.converted += 1
                group.produced += 1
            report.reject(
                counts,
                "The record could not be converted. Check the routes or the converter of its pack.",
            )
            return
        counts = report.packs.setdefault(pack.name, Counts())
        counts.records += 1
        if result.status == "unrouted":
            total.unrouted += 1
            counts.unrouted += 1
            return
        total.converted += 1
        counts.converted += 1
        try:
            for item in result.events:
                total.produced += 1
                counts.produced += 1
                if raw.doubtful:
                    item.trusted = ()
                try:
                    event = check(item, pack, self.ids, self.shapes)
                except Exception:
                    event = (
                        "The event could not be validated or encoded. "
                        "Check the values that its pack or converter supplies."
                    )
                if isinstance(event, str):
                    report.reject(counts, event)
                else:
                    yield pack.name, event
        except Exception:
            total.produced += 1
            counts.produced += 1
            report.reject(
                counts,
                "The converter could not finish the record. Check its code for an error on this "
                "kind of record.",
            )

    def flush(self, buffer: Buffer) -> None:
        """Stage the buffered events, one pack at a time. Split refused batches to isolate errors.

        Count an event that the store refuses as rejected. Raise any other error of the store. The
        buffer then holds only the events that are not staged yet.
        """
        consumed = 0

        def stage(name: str, events: list[Entry]) -> None:
            nonlocal consumed
            try:
                if isinstance(self.backend, DuckDBBackend):
                    receipt = self.backend.stage(self.dataset, [e for e, _ in events])
                else:
                    receipt = self.backend.stage(self.dataset, (e.unpack() for e, _ in events))
            except (TypeError, ValueError, OverflowError, RecursionError):
                if len(events) == 1:
                    report = events[0][1]
                    report.reject(
                        report.packs[name],
                        "The store refused the event. Check the values that its pack or converter "
                        "supplies.",
                    )
                    consumed += 1
                    return
                middle = len(events) // 2
                stage(name, events[:middle])
                stage(name, events[middle:])
                return
            buffer.staged.extend(receipt.staged)
            buffer.sizes[name] += receipt.bytes_written
            consumed += len(events)

        for name in list(buffer.groups):
            events = buffer.groups[name]
            consumed = 0
            try:
                stage(name, events)
            finally:
                # A retry must begin after every successful receipt, even after a split.
                buffer.count -= consumed
                if consumed:
                    buffer.encoded_bytes -= sum(len(events[i][0].encoded) for i in range(consumed))
                del events[:consumed]
                if not events:
                    del buffer.groups[name]
        self.shapes.clear()

    def buffer_event(
        self,
        current: Buffer,
        name: str,
        event: EncodedEvent,
        report: Report,
        finished: Buffer | None = None,
    ) -> bool:
        """Add one event and return whether that made the buffers flush.

        Both buffers count toward LIMIT and BYTE_LIMIT. When staging fails, mark the report for a
        retry and raise the error.
        """
        current.groups[name].append((event, report))
        current.count += 1
        # The JSON encoder escapes non-ASCII characters, so each character is a byte.
        current.encoded_bytes += len(event.encoded)
        count = current.count + (finished.count if finished else 0)
        size = current.encoded_bytes + (finished.encoded_bytes if finished else 0)
        if count < LIMIT and size < BYTE_LIMIT:
            return False
        try:
            if finished is not None:
                self.flush(finished)
            self.flush(current)
        except Exception:
            report.retry = True
            raise
        return True

    def read(self, report: Report, finished: Buffer, current: Buffer) -> Identity:
        """Read one file into the current buffer and return the identity of its decompressed bytes.

        Raise ReaderError or ValueError when no reader can take the file, and any error from reading
        or staging.
        """
        digest = Fingerprint()
        with open_records(
            report.path, self.config.components, registry=self.registry, observe=digest.update
        ) as (_, records):
            for raw in records:
                for name, event in self.events(raw, report):
                    self.buffer_event(current, name, event, report, finished)
        return digest.identity()
