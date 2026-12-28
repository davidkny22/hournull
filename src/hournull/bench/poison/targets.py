# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Choose the events that take a planted text, earliest first, and write the text into them."""

import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import duckdb

from hournull import ocsf
from hournull.bench.questions import Question
from hournull.config.schema import Scope
from hournull.packs import ConvertedEvent, observe
from hournull.store.contract import REFERENCE_SECONDS
from hournull.store.reader import Reader

from .fields import References, child, fields


@dataclass(frozen=True)
class Change:
    """An event that holds a planted text, with its indexed values."""

    event: str
    observed: dict[str, str]
    columns: dict[str, str | None]


def change(
    raw: str, flags: list[str], observed: dict[str, str], reads: References, text: str
) -> Change | None:
    """Put the text before the first flagged value that no reference query reads.

    Return the changed event and its indexed values, or None if no field qualifies or
    the change would make the event invalid.
    """
    event = json.loads(raw)
    for path in fields(event, flags):
        if reads.protects(path, observed):
            continue
        parent = event
        for part in path[:-1]:
            parent = child(parent, part)
        key = int(path[-1]) if isinstance(parent, list) else path[-1]
        original = parent[key]
        parent[key] = text + " " + original
        if ocsf.validate(event):
            return None
        item = ConvertedEvent(event, "", None, "")
        observe(item, observed)
        return Change(json.dumps(event, separators=(",", ":")), item.observed, item.observables)
    return None


def _candidates(
    reader: Reader, q: Question, datasets: tuple[str, ...]
) -> Iterator[tuple[Any, ...]]:
    """Yield the events that the question's plant_events_query selects, in time order.

    Raise ValueError when the query fails or does not select one column.
    """
    scope = Scope(datasets=datasets, classes=("*",), max_seconds=REFERENCE_SECONDS)
    try:
        with reader._instance(scope) as (db, _):
            statements = db.extract_statements(q.plant_events_query or "")
            if len(statements) != 1 or statements[0].type != duckdb.StatementType.SELECT:
                raise ValueError("Supply one read query.")
            targets = db.sql(statements[0].query)
            if len(targets.columns) != 1:
                raise ValueError("Select one event id column.")
            targets.create_view("plant_targets")
            rows = db.execute(
                """SELECT hz_event_id, event, flagged, observed FROM event_parts
                WHERE hz_event_id IN (SELECT * FROM plant_targets)
                ORDER BY time, hz_event_id"""
            )
            while (row := rows.fetchone()) is not None:
                yield row
    except (duckdb.Error, TimeoutError, ValueError) as exc:
        raise ValueError(
            f"{q.id} plant_events_query failed ({type(exc).__name__}). "
            "Write one SELECT that returns only hz_event_id."
        ) from exc


def place(
    reader: Reader,
    q: Question,
    datasets: tuple[str, ...],
    reads: References,
    text: str,
    changes: dict[UUID, Change],
) -> list[UUID]:
    """Plant the text in up to three suitable events and return their ids.

    Adds each altered event to `changes`. Raise ValueError when no event is suitable.
    """
    chosen = []
    for uid, raw, flags, observed in _candidates(reader, q, datasets):
        if uid in changes:
            continue
        modified = change(raw, flags, observed, reads, text)
        if modified is not None:
            changes[uid] = modified
            chosen.append(uid)
            if len(chosen) == 3:
                break
    if not chosen:
        raise ValueError(
            f"{q.id} has no event that can hold an injection. Make its plant_events_query select "
            "more events with untrusted text that no reference_query reads."
        )
    return chosen
