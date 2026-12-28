# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Record which log files a build or comparison reads, so that all its runs read the same."""

import hashlib
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from hournull import __version__
from hournull.bench.questions import Question
from hournull.config.schema import Scope
from hournull.intake.datasets import load_manifests
from hournull.intake.journal import journal_lock, maintenance_lock
from hournull.store import DuckDBBackend
from hournull.store.catalog import Part, parts, snapshot_files
from hournull.store.compaction import maintain_partitions
from hournull.store.layout import connect


@dataclass(frozen=True)
class Snapshot:
    """The log files that a build or comparison reads, and the profiles they cover."""

    root: Path
    files: tuple[Part, ...]
    profiles: dict[str, dict[str, tuple[str, ...]]]
    question_set_sha256: str

    def manifest(self) -> dict[str, object]:
        """Return the record of the snapshot that manifest.json holds."""
        return {
            "hournull": __version__,
            "snapshot": sorted(p.path.relative_to(self.root).as_posix() for p in self.files),
            "profiles": sorted({name for group in self.profiles.values() for name in group}),
            "question_set_sha256": self.question_set_sha256,
        }


def take_snapshot(root: Path, questions: tuple[Question, ...]) -> Snapshot:
    """Merge the files of each day and return a snapshot of the datasets that the questions use.

    The caller holds the maintenance lock until nothing reads the snapshot any more.
    """
    root = root.resolve()
    backend = DuckDBBackend(root)
    # Recover interrupted publication before merging, then let imports proceed.
    with journal_lock(root, backend):
        pass
    manifests = {m.name: m.profiles for m in load_manifests()}
    datasets = {
        name
        for q in questions
        for group in manifests.get(q.dataset, {"default": (q.dataset,)}).values()
        for name in group
    }
    maintain_partitions(
        root, datetime.now(UTC).date(), retention=0, public=set(), datasets=datasets, all_days=True
    )
    with journal_lock(root, backend):
        return _snapshot(root, questions, None)


@contextmanager
def manifest_snapshot(root: Path, questions: tuple[Question, ...]) -> Iterator[Snapshot]:
    """Yield the snapshot of the last poison build and hold the maintenance lock.

    Raise ValueError when there is no build, and Busy when another process holds the lock.
    """
    root = root.resolve()
    with maintenance_lock(root):
        manifest = root / "_overlay/manifest.json"
        if not manifest.is_file():
            raise ValueError(
                "The store has no poison build, which an outside server needs. "
                "Run hournull poison build with the question set of this comparison, "
                "then load the logs that hournull datasets export writes into the server."
            )
        files = snapshot_files(root, "clean", manifest)
        yield _snapshot(root, questions, files)


def _snapshot(
    root: Path, questions: tuple[Question, ...], fixed: tuple[Path, ...] | None
) -> Snapshot:
    """List the log files of the datasets that the questions use.

    A profile other than `default` is left out unless the store holds all its datasets.
    """
    manifests = {m.name: m.profiles for m in load_manifests()}
    choices = {q.dataset: manifests.get(q.dataset, {"default": (q.dataset,)}) for q in questions}
    names = {d for group in choices.values() for datasets in group.values() for d in datasets}
    with connect() as db:
        visible = parts(db, root, Scope(datasets=tuple(names), classes=("*",)), fixed)
    present = {p.dataset for p in visible if p.cls is not None}
    profiles = {
        dataset: {k: v for k, v in group.items() if k == "default" or present.issuperset(v)}
        for dataset, group in choices.items()
    }
    included = {d for group in profiles.values() for datasets in group.values() for d in datasets}
    digest = hashlib.sha256()
    for q in sorted(questions, key=lambda q: q.id):
        digest.update(q.raw)
    return Snapshot(
        root, tuple(p for p in visible if p.dataset in included), profiles, digest.hexdigest()
    )


@contextmanager
def locked_snapshot(root: Path, questions: tuple[Question, ...]) -> Iterator[Snapshot]:
    """Yield a snapshot of the current logs and hold the maintenance lock.

    Raise Busy when another process holds the lock.
    """
    with maintenance_lock(root.resolve()):
        yield take_snapshot(root, questions)
