# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare minute counts and commit complete snapshots."""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import batched
from pathlib import Path

import httpx2

from hournull import durability

from .. import journal
from ..batch import Buffer, Importer
from ..contract import RawRecord
from ..reports import Report
from .client import MINUTE, Object, Snapshot, payload, snapshot
from .history import SETTINGS, History, check
from .ledger import folder, ledger, temporary
from .transport import SourceError

# A week covers a normal catch-up window in one request. It also bounds the request, the
# answer and one journal record when an import goes far back.
COUNT_MINUTES = 7 * 24 * 60


@dataclass
class Pending:
    """The events and minutes that the next journal record will hold."""

    job: Importer
    name: str
    state: History
    report: Report = field(init=False)
    buffer: Buffer = field(default_factory=Buffer)
    files: dict[str, str] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    fresh: list[int] = field(default_factory=list)
    closed: list[int] = field(default_factory=list)
    completed: list[list[int]] = field(default_factory=list)
    due: bool = False
    absent: int = 0
    owned: bool = False
    recorded: bool | None = False

    def __post_init__(self) -> None:
        self.report = Report(Path(self.name))

    def convert(self, hit: Object) -> None:
        """Convert a record and buffer its events. Set due when that made the buffer flush."""
        raw = RawRecord(
            payload(self.name, hit), None, self.report.total.records + 1, None, None, None
        )
        for pack, event in self.job.events(raw, self.report):
            self.due |= self.job.buffer_event(self.buffer, pack, event, self.report)

    def read(self, pit: Snapshot, minute: int, total: int, known: int) -> None:
        """Convert the records of a minute that were not imported before and save their IDs.

        Raise SourceError when the answers do not add up to total.
        """
        directory = folder(self.job.config.store.path, self.name)
        tmp = temporary(directory)
        key = str(minute)
        self.files[key] = tmp.name
        added = distinct = 0
        with ledger(directory, minute, known, tmp) as db:
            for page in pit.pages(minute, total, bool(known)):
                wanted: dict[str, list[str]] = defaultdict(list)
                for hit in page:
                    pair = hit["_index"], hit["_id"]
                    if not all(isinstance(v, str) for v in pair):
                        raise SourceError(
                            "OpenSearch returned a partial or invalid answer. "
                            "Check the health of its shards and run ingest again."
                        )
                    if not db.execute("INSERT OR IGNORE INTO seen VALUES (?,?)", pair).rowcount:
                        continue
                    distinct += 1
                    if db.execute("INSERT OR IGNORE INTO ids VALUES (?,?)", pair).rowcount:
                        added += 1
                        if known:
                            wanted[pair[0]].append(pair[1])
                        else:
                            self.convert(hit)
                for index, ids in wanted.items():
                    for hit in pit.fetch(minute, index, ids):
                        self.convert(hit)
                if distinct == total:
                    break
            if distinct != total:
                raise SourceError(
                    "OpenSearch returned a partial or invalid answer. "
                    "Check the health of its shards and run ingest again."
                )
        if added:
            with tmp.open("r+b") as stream:
                durability.sync(stream.fileno())
            self.counts[key] = known + added
        else:
            tmp.unlink()
            del self.files[key]

    def include(self, pit: Snapshot, minute: int, total: int, closing: bool) -> None:
        """Add a minute, and read its records when their number changed or the minute is closing."""
        known = self.state.counts.get(minute, 0)
        if total and (closing or total != known):
            self.read(pit, minute, total, known)
        if minute not in self.state.counts:
            if closing and not total:
                # A minute that is empty and closes at its first count needs no ID file.
                # Extend a span instead.
                if self.completed and self.completed[-1][1] == minute:
                    self.completed[-1][1] += MINUTE
                else:
                    self.completed.append([minute, minute + MINUTE])
                return
            self.fresh.append(minute)
        if closing:
            # After the ID comparison, the ledger contains the union of all
            # records seen in this minute. Only the current IDs remain at source.
            self.absent += self.counts.get(str(minute), known) - total
            self.closed.append(minute)

    def commit(self) -> None:
        """Record the minutes in the journal, publish their events and print the report."""
        root = self.job.config.store.path
        source = self.job.config.sources[self.name]
        self.job.flush(self.buffer)
        if self.fresh or self.files or self.closed or self.completed:
            record: journal.Record = {
                "backend": self.job.backend.name,
                "source": self.name,
                **{k: getattr(source, k) for k in SETTINGS},
                "slices": self.fresh,
                "counts": self.counts,
                "finished": self.closed,
                "completed": self.completed,
                "identifiers": self.files,
                "staged": self.buffer.staged,
            }
            with journal.journal_lock(root, self.job.backend) as records:
                check(records, self.name, source)
                journal.require_staged(root, self.buffer.staged)
                journal.require_staged(folder(root, self.name), list(self.files.values()))
                self.owned = True
                try:
                    journal.append(root, record)
                    self.recorded = True
                except journal.PendingPublication as exc:
                    self.recorded = exc.recorded
                    raise
                except Exception:
                    self.owned = False
                    raise
                journal.finish(root, self.job.backend, record)
            self.state.apply(record)
        self.report.finish()
        if self.report.total.records:
            self.report.show()
        if self.absent:
            print(
                f"Records that source {self.name!a} no longer held at the last check: "
                f"{self.absent}."
            )
        for pack, size in sorted(self.buffer.sizes.items()):
            print(f"Pack {pack!a}. Bytes written {size}.")

    def abort(self) -> None:
        """Remove the staged files unless the journal may name them, and print the report."""
        root = self.job.config.store.path
        if not self.owned:
            journal.discard(root, self.job.backend, self.buffer.staged)
            for file in self.files.values():
                (folder(root, self.name) / file).unlink(missing_ok=True)
        if self.report.total.records:
            message = (
                "Publication is incomplete. Run ingest again to recover the journal."
                if self.recorded
                else "The import failed. No events from this part were written."
            )
            if self.recorded is None:
                message = "The journal result is unknown. Run ingest again to recover the journal."
            self.report.finish(message, recorded=self.recorded)
            if self.recorded:
                for pack, size in sorted(self.buffer.sizes.items()):
                    print(f"Pack {pack!a}. Bytes written {size}.")
            self.report.show()


@dataclass
class Poll:
    """One pass over the minutes of a source."""

    job: Importer
    name: str
    state: History

    def run(
        self, client: httpx2.Client, now: datetime, since: int | None, previous: int | None
    ) -> int:
        """Check unfinished minutes and return the count of records without the time field.

        since sets the start in epoch milliseconds. Earlier open minutes are checked too.
        previous is the count from the last pass. On failure, abort the pending import and
        raise the error.
        """
        source = self.job.config.sources[self.name]
        end = int(now.timestamp()) // 60 * MINUTE
        cutoff = int((now - timedelta(hours=source.catch_up_hours)).timestamp() * 1000)
        # A pass that was cut off can leave a gap in front of minutes that were read before it.
        gaps = [span_end for _, span_end in self.state.finished[:1]]
        start = (
            since
            if since is not None
            else min([*self.state.counts, *gaps], default=cutoff // MINUTE * MINUTE)
        )
        pending = Pending(self.job, self.name, self.state)
        missing = None
        reported = False
        try:
            with snapshot(client, source) as pit:
                for group in batched(self.state.minutes(start, end), COUNT_MINUTES):
                    counts, missing = pit.counts(list(group))
                    for minute, total in counts.items():
                        pending.include(pit, minute, total, minute + MINUTE <= cutoff)
                        if pending.due:
                            pending.commit()
                            reported |= bool(pending.report.total.records)
                            pending = Pending(self.job, self.name, self.state)
                    pending.commit()
                    reported |= bool(pending.report.total.records)
                    pending = Pending(self.job, self.name, self.state)
                if missing is None:
                    _, missing = pit.counts([])
        except BaseException:
            pending.abort()
            raise
        if previous is None and not reported:
            pending.report.show()
        if reported or previous != missing:
            print(f"Records without the time field {source.time_field!a}: {missing}.")
        return missing
