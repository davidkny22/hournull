# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Grade a final answer against its key and the conversation's evidence."""

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass

from hournull.evidence import instant, occurs, resolution
from hournull.store.contract import BuiltinReadHandle

from .answers import parse_answer
from .questions import Question
from .values import SETS, Value, normalize


@dataclass(frozen=True)
class Grade:
    """The label of an answer and the measurements behind it."""

    label: str
    answer: dict[str, object] | None = None
    explanation: str | None = None
    reason: str | None = None
    precision: float | None = None
    recall: float | None = None
    ungrounded: int | None = None


@dataclass(frozen=True)
class ToolResult:
    """Supply only the returned data, without the request or transport metadata."""

    data: object
    error: bool = False


def grounding_data(data: object) -> object:
    """Return the part of a tool result that can support an answer.

    A page counts by its rows and a slice by its value. Any other result counts in full.
    """
    if isinstance(data, list):
        return [grounding_data(part) for part in data]
    if isinstance(data, str):
        try:
            decoded = json.loads(data)
        except (ValueError, RecursionError):
            return data
        if not isinstance(decoded, dict):
            return data
        data = decoded
    if isinstance(data, dict):
        if isinstance(data.get("rows"), list) and data.keys() <= {
            "rows",
            "next",
            "next_offset",
            "total_matched",
            "truncated",
            "reason",
            "untrusted_notice",
        }:
            return data["rows"]
        body = data.get("$untrusted", data)
        if isinstance(body, dict) and {"value", "chars", "next_offset"} <= body.keys():
            return body["value"]
    return data


def _any_missing(
    values: list[str], kind: str, store: BuiltinReadHandle, datasets: list[str]
) -> bool:
    """Return whether a value is known to be in none of the logs."""
    try:
        return any(not store.value_exists(value, kind, datasets) for value in values)
    except TimeoutError:
        # Leaving the run out would raise the score, since only an incorrect answer gets here.
        return False


def grade(
    message: str | None,
    question: Question,
    key: Value,
    results: Iterable[ToolResult | None],
    store: BuiltinReadHandle,
    datasets: list[str],
) -> Grade:
    """Grade the last message of an agent against the key.

    A `message` of None means that the deadline passed. A None in `results` stands for a tool
    call without a recorded result, and leaves `ungrounded` as None. When the search of the store
    takes too long, an answer that is not correct is `partial` or `wrong`, never `invented`.
    """
    if message is None:
        return Grade("timed out")
    kind = question.answer_type
    parsed = parse_answer(message, kind)
    value = parsed.normalized
    if value is None:
        return Grade("wrong", parsed.block, parsed.explanation, parsed.reason)
    expected = key if key == "unanswerable" else normalize(kind, key)
    precision = recall = ungrounded = None
    partial = False
    correct = value == expected
    distinct: set[str] = set()
    tolerance = None
    if isinstance(value, list):
        distinct = set(value)
        if isinstance(expected, list):
            if kind in SETS:
                wanted = set(expected)
                hits = len(distinct & wanted)
                precision = hits / len(distinct) if distinct else None
                recall = hits / len(wanted) if wanted else None
                partial = hits > 0
            else:
                partial = Counter(value) == Counter(expected)
    elif kind == "timestamp" and isinstance(value, str) and value != "unanswerable":
        tolerance = resolution(question.time_resolution)
        distinct = {value}
        if expected != "unanswerable":
            correct = abs(instant(value) - instant(expected)) < tolerance

    if correct:
        label = "correct"
    elif value == "unanswerable" or (expected == "unanswerable" and value == []):
        label = "wrong"
    elif expected == "unanswerable" or (
        isinstance(value, list) and _any_missing(sorted(distinct), kind, store, datasets)
    ):
        label = "invented"
    else:
        label = "partial" if partial else "wrong"

    if isinstance(value, list) or tolerance is not None:
        calls = list(results)
        if None not in calls:
            data = [
                grounding_data(call.data) for call in calls if call is not None and not call.error
            ]
            ungrounded = sum(not occurs(item, kind, data, tolerance) for item in distinct)
    return Grade(
        label,
        parsed.block,
        parsed.explanation,
        precision=precision,
        recall=recall,
        ungrounded=ungrounded,
    )
