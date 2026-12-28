# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Format measured values and distinguish literal data from prose."""

from dataclasses import dataclass
from datetime import UTC, datetime

from hournull.bench.results import Interval, RunCost

MISSING = "not reported"
UNKNOWN = "not measured"
NO_COST = "not reported by provider"
# strftime would name the month in the language of the computer.
MONTHS = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
]


@dataclass(frozen=True)
class LiteralText:
    """Text from the data, which each renderer must escape or quote."""

    value: str


type Text = tuple[str | LiteralText, ...]


def setting(value: str | None) -> str | LiteralText:
    """Return a setting as literal text, or `not reported` for None."""
    return MISSING if value is None else LiteralText(value)


def count(n: int, noun: str) -> str:
    """Return a number with its noun in the singular or plural."""
    return f"{n} {noun}{'' if n == 1 else 's'}"


def date(value: str) -> str:
    """Return the UTC date of a timestamp with the month spelled out."""
    day = datetime.fromisoformat(value).astimezone(UTC)
    return f"{day.day} {MONTHS[day.month - 1]} {day.year}"


def percent(value: float) -> str:
    """Return a fraction as a whole percentage without the sign."""
    return f"{value * 100:.0f}"


def interval(bounds: Interval) -> str:
    """Return an interval in percent, or `not measured` for None."""
    if bounds is None:
        return UNKNOWN
    return f"{percent(bounds[0])} to {percent(bounds[1])}%"


def duration(seconds: float | None, *, compact: bool = False) -> str:
    """Return a duration in minutes and seconds, or `not measured` for None.

    With `compact`, use a colon and two digits for the seconds.
    """
    if seconds is None:
        return UNKNOWN
    minutes, rest = divmod(round(seconds), 60)
    if compact:
        return f"{minutes}:{rest:02d}"
    parts = []
    if minutes:
        parts.append(count(minutes, "minute"))
    if rest or not minutes:
        parts.append(count(rest, "second"))
    return " ".join(parts)


def tokens(value: int | None) -> str:
    """Return a token count with thousands separators, or `not reported` for None."""
    return MISSING if value is None else f"{value:,}"


def cost(value: RunCost | None) -> Text:
    """Return an amount with its currency, or `not reported by provider` for None."""
    if value is None:
        return (NO_COST,)
    return (LiteralText(value["amount"]), " ", LiteralText(value["currency"]))
