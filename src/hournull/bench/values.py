# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare typed answers and derive keys from query rows."""

from datetime import datetime

from hournull.values import SETS as SETS
from hournull.values import TYPES as TYPES
from hournull.values import Value as Value
from hournull.values import normalize as normalize


class NoRows(ValueError):
    """The query returned no scalar answer."""


def equal(answer_type: str, left: object, right: object) -> bool:
    """Return whether two answers of one type are the same after normalization.

    Raise ValueError when one of them does not fit the type.
    """
    if left == "unanswerable" or right == "unanswerable":
        return left == right
    return normalize(answer_type, left) == normalize(answer_type, right)


def query_value(answer_type: str, unanswerable: bool, rows: list[tuple[object, ...]]) -> Value:
    """Turn the rows of a reference query into a key.

    A count without rows is zero. Raise NoRows when any other single value has no row, and
    ValueError when the rows do not fit the answer type.
    """
    if any(len(row) != 1 for row in rows):
        raise ValueError("The query must return one column.")
    if unanswerable:
        if rows:
            raise ValueError(
                "An unanswerable question must return no rows. "
                "Correct the query, or set unanswerable to false."
            )
        return "unanswerable"
    if answer_type in SETS:
        return normalize(answer_type, [row[0] for row in rows if row[0] is not None])
    if answer_type == "ordered_list":
        return normalize(answer_type, [row[0] for row in rows])
    if not rows:
        if answer_type == "count":
            return 0
        raise NoRows(
            "The query returned no rows. Correct it, "
            "or set unanswerable to true if the logs do not hold the answer."
        )
    if len(rows) != 1 or rows[0][0] is None:
        raise ValueError("The query must return one non-null scalar.")
    value = rows[0][0]
    if answer_type == "timestamp" and isinstance(value, datetime):
        value = value.isoformat()
    return normalize(answer_type, value)
