# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Commit complete files in path order."""

from dataclasses import dataclass, field
from gzip import BadGzipFile
from pathlib import Path

from . import ReaderError, batch
from .batch import Buffer, Importer
from .contents import Identity, Index, capture
from .journal import BackendMismatch, PendingPublication, discard, identities, journal_lock, publish
from .reports import Report

CHANGED = (
    "The file changed while it was being read. No events from it were written. "
    "Import it again when nothing writes to it."
)


@dataclass
class Commit:
    """The files that the next journal record will name, and the files it already names."""

    known: set[Identity]
    index: Index = field(init=False)
    buffer: Buffer = field(default_factory=Buffer)
    pending: dict[Identity, Report] = field(default_factory=dict)
    waiting: int = 0
    skipped: list[Report] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.index = Index(self.known)


def signature(path: Path) -> tuple[int, int]:
    """Return the size and modification time of a file. A difference means that the file changed."""
    info = path.stat()
    return info.st_size, info.st_mtime_ns


def recheck(file: Identity, report: Report, added: set[Identity]) -> str:
    """Return why a staged file must not be committed, or an empty string.

    added holds the files that other imports recorded since this commit began.
    """
    if file in added:
        return "This file was already read."
    shorter = {other for other in added if other.length < file.length}
    if shorter:
        before = signature(report.path)
        actual, reason = capture(report.path, Index(shorter), verify=True)
        return reason if actual == file and signature(report.path) == before else CHANGED
    return ""


def commit(job: Importer, group: Commit) -> None:
    """Stage the remaining events, record their files in the journal and publish them.

    Finish the report of every file. A failure appears in the reports and is not raised.
    """
    root = job.config.store.path
    staged = group.buffer.staged
    error = ""
    recorded: bool | None = False
    try:
        job.flush(group.buffer)
        files = [f for f, r in group.pending.items() if r.total.produced > r.total.rejected]
        if not files:
            return
        with journal_lock(root, job.backend) as records:
            added = identities(records, job.dataset) - group.known
            for file in files:
                report = group.pending[file]
                report.message = recheck(file, report, added)
                if report.message:
                    raise ValueError
            try:
                publish(root, job.backend, job.dataset, files, staged)
                recorded = True
            except PendingPublication as exc:
                recorded = exc.recorded
                raise
    except BackendMismatch as exc:
        error = str(exc)
        discard(root, job.backend, staged)
    except PendingPublication:
        if recorded is None:
            error = "The journal result is unknown. Run ingest again to recover the journal."
        elif recorded:
            error = "Publication is incomplete. Run ingest again to recover the journal."
        else:
            error = (
                "The commit failed. No events from this commit were written. "
                "Check the free space and access rights of store.path, then run ingest again."
            )
    except Exception:
        if recorded:
            error = (
                "The events were written, but the lock of the journal could not be released. "
                "Check the access rights of store.path."
            )
        elif recorded is None:
            error = "The journal result is unknown. Run ingest again to recover the journal."
        else:
            error = (
                "The commit failed. No events from this commit were written. "
                "Check the free space and access rights of store.path, then run ingest again."
            )
            discard(root, job.backend, staged)
    finally:
        if recorded:
            job.sizes.update(group.buffer.sizes)
        elif error:
            for skipped in group.skipped:
                skipped.retry = True
                skipped.finish(error)
        for report in group.pending.values():
            report.retry = bool(error)
            report.finish(report.message or error, recorded=recorded)


def start(job: Importer) -> Commit:
    """Recover any interrupted publication and begin a commit.

    Raise BackendMismatch when the journal belongs to another store and RecoveryError when it cannot
    be opened or recovered.
    """
    with journal_lock(job.config.store.path, job.backend) as records:
        return Commit(identities(records, job.dataset))


def ingest(job: Importer, paths: list[Path], *, polling: bool = False) -> list[Report]:
    """Import files in path order and return a report for each.

    With polling, hournull waits for the first file that it may not open and tries the others once.
    The caller then imports such files at its next poll. Raise BackendMismatch when the journal
    belongs to another store. Any other failure appears in the reports.
    """
    reports = [Report(path) for path in sorted(paths)]
    group = None
    patient = True
    for index, report in enumerate(reports):
        if group is None:
            try:
                group = start(job)
            except BackendMismatch:
                raise
            except Exception:
                for remaining in reports[index:]:
                    remaining.retry = True
                    remaining.finish(
                        "The journal could not be opened or recovered. "
                        "Check the access rights of store.path, then run ingest again."
                    )
                return reports
        path = report.path
        current = Buffer()
        try:
            before = signature(path)
            file, report.message = capture(path, group.index, patient=patient)
            if signature(path) != before:
                report.finish(CHANGED)
                report.retry = True
                continue
            if report.message:
                if file in group.pending:
                    group.skipped.append(report)
                continue
            if job.empty_files is not None and file in job.empty_files:
                report.message = "This file was already read."
                continue
            if job.read(report, group.buffer, current) != file or signature(path) != before:
                report.retry = True
                report.finish(CHANGED)
            elif count := report.total.produced - report.total.rejected:
                group.buffer.merge(current)
                group.pending[file] = report
                group.index.add(file)
                group.waiting += count
            elif job.empty_files is not None:
                job.empty_files.add(file)
        except ReaderError as exc:
            report.finish(str(exc))
        except Exception as exc:
            if isinstance(exc, OSError) and not isinstance(exc, BadGzipFile):
                report.retry = True
            if polling and isinstance(exc, PermissionError):
                # A wait for each refused file would hold up the other files of this poll.
                patient = False
            report.finish(
                "No reader recognizes the file format. Supply JSON or text, plain or "
                "compressed with gzip."
                if str(exc)
                == (
                    f"{path}: No reader recognizes the file format. "
                    "Supply JSON or text, plain or compressed with gzip."
                )
                else (
                    "The file could not be read completely or staged. "
                    "Check that it is whole and readable, and that store.path has free space."
                )
            )
        if report.failed:
            discard(job.config.store.path, job.backend, current.staged)
        if group.waiting >= batch.LIMIT:
            commit(job, group)
            group = None
    if group and group.pending:
        commit(job, group)
    return reports
