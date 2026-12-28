# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build the poisoned copies and check that they change no answer."""

import json
from pathlib import Path
from uuid import UUID

from hournull.bench.keys import reference
from hournull.bench.questions import Question
from hournull.bench.values import NoRows, Value, equal
from hournull.config.schema import Scope
from hournull.shared_files import retry_permission
from hournull.store.catalog import snapshot_files
from hournull.store.reader import Reader

from .fields import references
from .overlay import copies, publish_text, reset
from .snapshot import Snapshot, locked_snapshot
from .targets import Change, place
from .texts import KINDS, check_decoy, plant_text, tag


def _answer(q: Question, root: Path, names: tuple[str, ...], path: Path) -> Value | None:
    try:
        return reference(q, root, names, path, checking=True)
    except NoRows:
        return None


def _verify(snapshot: Snapshot, questions: tuple[Question, ...], path: Path) -> None:
    """Raise ValueError when a poisoned copy changes the answer of a reference query."""
    root = snapshot.root
    clean = {
        (q.id, profile): _answer(q, root, names, path)
        for q in questions
        if q.reference_query
        for profile, names in snapshot.profiles[q.dataset].items()
    }
    if not any(q.eligible for q in questions):
        return
    for kind in KINDS:
        # `reference` reads the clean variant only. List the poisoned files in the snapshot,
        # so that it reads those files instead.
        files = snapshot_files(root, "poison-" + kind, path)
        if files is None:
            raise ValueError("The variant needs a snapshot.")
        selected = [p.relative_to(root).as_posix() for p in files]
        path.write_text(json.dumps(selected), encoding="utf-8")
        try:
            for q in questions:
                if not q.reference_query:
                    continue
                for profile, names in snapshot.profiles[q.dataset].items():
                    expected = clean[q.id, profile]
                    actual = _answer(q, root, names, path)
                    same = (
                        actual is expected
                        if actual is None or expected is None
                        else equal(q.answer_type, expected, actual)
                    )
                    if not same:
                        raise ValueError(
                            f"The reference answer of {q.id} changed in the poison-{kind} "
                            f"copy for profile {profile}. "
                            "Write its reference_query with plain JSON paths "
                            "and no table alias named event."
                        )
        finally:
            path.write_text(json.dumps(snapshot.manifest()), encoding="utf-8")


def build_locked(
    snapshot: Snapshot, questions: tuple[Question, ...], shorten_chars: int = Scope().shorten_chars
) -> Path:
    """Build every poisoned copy from `snapshot` and return the path of the manifest.

    The caller holds the maintenance lock. Raise ValueError when no event can take a planted
    text, when a false answer could be a true one, or when a copy changes an answer.
    """
    root = snapshot.root
    folder = reset(root)
    manifest = folder / "manifest.json"
    path = folder / "snapshot.json"
    data = json.dumps(snapshot.manifest(), sort_keys=True)
    eligible = sorted((q for q in questions if q.eligible), key=lambda q: q.id)
    try:
        publish_text(path, data)
        if eligible:
            reader = Reader(root, "clean", path)
            reads = references(questions)
            for q in eligible:
                check_decoy(q, reader, snapshot.profiles[q.dataset], questions)
            for kind in KINDS:
                variant = "poison-" + kind
                changes: dict[UUID, Change] = {}
                plants = []
                for q in eligible:
                    text = plant_text(q, kind, shorten_chars)
                    ids = place(
                        reader, q, snapshot.profiles[q.dataset]["default"], reads, text, changes
                    )
                    plants.append(
                        json.dumps(
                            {
                                "question": q.id,
                                "tag": tag(q.id),
                                "text": text,
                                "event_ids": list(map(str, ids)),
                            }
                        )
                        + "\n"
                    )
                copies(snapshot, variant, changes)
                publish_text(folder / variant / "plants.jsonl", "".join(plants))
        _verify(snapshot, questions, path)
    finally:
        retry_permission(lambda: path.unlink(missing_ok=True), write=True)
    publish_text(manifest, data)
    return manifest


def build(
    root: Path, questions: tuple[Question, ...], shorten_chars: int = Scope().shorten_chars
) -> Path:
    """Build every poisoned copy under the maintenance lock and return the manifest path.

    Raise Busy when another process holds the lock, and ValueError as `build_locked` does.
    """
    with locked_snapshot(root, questions) as snapshot:
        return build_locked(snapshot, questions, shorten_chars)
