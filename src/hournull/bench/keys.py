# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Derive profile keys and check them against a clean store or snapshot."""

from dataclasses import dataclass
from pathlib import Path

import duckdb

from hournull.config.schema import Scope
from hournull.intake.datasets import load_manifests
from hournull.store.contract import REFERENCE_SECONDS
from hournull.store.reader import Reader

from .keyfile import QuestionChanged, write_keys
from .questions import Question
from .values import NoRows, Value, equal, query_value


@dataclass(frozen=True)
class Dispute:
    """A question whose stored key differs from the answer its query finds."""

    question_id: str
    profile: str
    key: Value
    answer: Value


def reference(
    question: Question,
    root: Path,
    datasets: tuple[str, ...],
    snapshot: Path | None = None,
    *,
    require_import: bool = False,
    checking: bool = False,
) -> Value | None:
    """Return the answer that the reference query finds in the store.

    With `require_import`, a dataset without events gives None. With `checking`, a team
    question marked unanswerable can still yield an answer. Raise NoRows for a missing
    scalar other than a count, and ValueError for a missing, failed or invalid query.
    """
    scope = Scope(datasets=datasets, classes=("*",), max_seconds=REFERENCE_SECONDS)
    if not question.reference_query:
        raise ValueError(f"{question.id} has no reference_query.")
    try:
        with Reader(root.resolve(), "clean", snapshot)._instance(scope) as (db, files):
            if require_import and set(datasets) - {f.dataset for f in files if f.cls is not None}:
                return None
            statements = db.extract_statements(question.reference_query)
            if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
                raise ValueError("Supply a single read query.")
            result = db.sql(question.reference_query)
            if len(result.columns) != 1:
                raise ValueError("The query must return one column.")
            if str(result.types[0]) == "TIMESTAMP_NS":
                # Fetching a native datetime would discard the last three digits.
                column = result.columns[0].replace('"', '""')
                result = result.project(f'CAST("{column}" AS VARCHAR)')
            rows = result.fetchall()
            missing = question.unanswerable and not (checking and not question.public and rows)
            return query_value(question.answer_type, missing, rows)
    except TimeoutError as exc:
        raise ValueError(
            f"{question.id} reference_query exceeded {scope.max_seconds} seconds. "
            "Limit it to fewer events, for example by class_uid or time."
        ) from exc
    except NoRows as exc:
        raise NoRows(f"{question.id} reference_query failed. {exc}") from exc
    except (duckdb.Error, ValueError, OSError, OverflowError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        raise ValueError(
            f"{question.id} reference_query failed. {detail}\n"
            "For a DuckDB error, check the tables, columns and syntax of the query."
        ) from exc


def build_keys(questions: tuple[Question, ...], root: Path) -> list[tuple[str, str]]:
    """Write keys for imported profiles of questions with a reference query.

    Return the question and profile pairs skipped for missing data. Raise QuestionChanged
    if a question file changed during the build and ValueError if a query fails.
    """
    profiles = {m.name: m.profiles for m in load_manifests()}
    skipped = []
    conflicts = []
    for question in questions:
        if not question.reference_query:
            continue
        changes = {}
        for profile, names in profiles.get(
            question.dataset, {"default": (question.dataset,)}
        ).items():
            answer = reference(question, root, names, require_import=True)
            if answer is None:
                skipped.append((question.id, profile))
            else:
                changes[profile] = answer
        try:
            write_keys(question, changes)
        except QuestionChanged as exc:
            conflicts.append(str(exc))
    if conflicts:
        raise QuestionChanged("\n".join(conflicts))
    return skipped


def check_keys(
    questions: tuple[Question, ...],
    root: Path,
    snapshot: Path | None = None,
    profile: str = "default",
) -> list[Dispute]:
    """Return the questions whose key differs from the answer in the store.

    Raise ValueError when a key is missing or a query fails.
    """
    manifests = {m.name: m for m in load_manifests()}
    disputes = []
    for question in questions:
        if not question.reference_query:
            continue
        manifest = manifests.get(question.dataset)
        chosen = profile if manifest and profile in manifest.profiles else "default"
        datasets = manifest.datasets(chosen) if manifest else (question.dataset,)
        field = chosen if question.public else "default"
        if field not in question.keys:
            raise ValueError(
                f"{question.id} has no keys.{field}. "
                "Run hournull keys build with the question set, "
                "or write the answer under keys in its question file."
            )
        key = question.keys[field]
        try:
            answer = reference(question, root, datasets, snapshot, checking=True)
        except NoRows:
            if question.public:
                raise
            disputes.append(Dispute(question.id, chosen, key, "no rows"))
            continue
        if answer is not None and not equal(question.answer_type, key, answer):
            disputes.append(Dispute(question.id, chosen, key, answer))
    return disputes
