# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Parse source times without rounding through floating point seconds."""

import re
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from .model import Operation

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_NUMBER = re.compile(r"([+-]?)([0-9]+)(?:\.([0-9]+))?")
_EXTRA = re.compile(r"([.,][0-9]{6})[0-9]+")


_ISO = re.compile(
    r"[0-9]{4}-?(?:[0-9]{2}-?[0-9]{2}|W[0-9]{2}(?:-?[1-7])?)"
    r"(?:[T ][0-9]{2}(?::?[0-9]{2}(?::?[0-9]{2})?)?(?:[.,][0-9]+)?"
    r"(?:Z|[+-][0-9]{2}(?::?[0-5][0-9])?)?)?"
)


def iso8601(text: str) -> datetime:
    """Return an ISO 8601 time, without a zone when the text names none.

    Raise ValueError when the text is not an ISO 8601 time.
    """
    if not _ISO.fullmatch(text):
        raise ValueError("The ISO 8601 time is invalid.")
    return datetime.fromisoformat(text)


def epoch(text: str) -> datetime:
    """Return the time of an epoch number.

    Up to 11 digits are seconds, up to 14 milliseconds, up to 17 microseconds and up to 19
    nanoseconds. Raise ValueError or OverflowError for any other text.
    """
    if not re.fullmatch(r"[+-]?[0-9]{1,19}", text):
        raise ValueError("The epoch time is invalid.")
    digits = len(text.lstrip("+-"))
    if digits <= 11:
        return epoch_s(text)
    if digits <= 14:
        return epoch_ms(text)
    micros = int(text) if digits <= 17 else int(text) // 1000
    return _EPOCH + timedelta(microseconds=micros)


def _epoch(text: str, places: int) -> datetime:
    match = _NUMBER.fullmatch(text)
    if not match:
        raise ValueError("The epoch time is invalid.")
    whole = match[2].lstrip("0") or "0"
    # Bound integer conversion by the representable range in the source unit.
    unit = timedelta(microseconds=10**places)
    if len(whole) > len(str((datetime.max.replace(tzinfo=UTC) - _EPOCH) // unit)):
        raise ValueError("The epoch time is outside the calendar.")
    fraction = (match[3] or "")[:places].ljust(places, "0")
    return _EPOCH + timedelta(microseconds=int(match[1] + whole + fraction))


def epoch_s(text: str) -> datetime:
    """Return the time of a number of seconds.

    Raise ValueError or OverflowError for any other text.
    """
    return _epoch(text, 6)


def epoch_ms(text: str) -> datetime:
    """Return the time of a number of milliseconds.

    Raise ValueError or OverflowError for any other text.
    """
    return _epoch(text, 3)


def strptime(text: str, fmt: str) -> datetime:
    """Return the time that a strptime format reads. Drop the digits after the microseconds.

    Raise ValueError when the text does not match.
    """
    if "%f" in fmt:
        text = _EXTRA.sub(r"\1", text)
    return datetime.strptime(text, fmt)


def parse_time(text: str, op: Operation, zone: ZoneInfo | None = None) -> datetime:
    """Return a source time in UTC, using zone when the text names none.

    Raise ValueError when the time is invalid or has no zone.
    """
    name, arg = op
    try:
        match name:
            case "iso8601":
                instant = iso8601(text)
            case "epoch":
                instant = epoch(text)
            case "epoch_s":
                instant = epoch_s(text)
            case "epoch_ms":
                instant = epoch_ms(text)
            case "strptime":
                instant = strptime(text, arg)
            case _:
                raise ValueError
        if instant.tzinfo is None:
            if zone is None:
                raise ValueError
            instant = instant.replace(tzinfo=zone)
        return instant.astimezone(UTC)
    except (ValueError, OverflowError, re.error, IndexError):
        pass
    raise ValueError("The time is invalid or lacks a time zone.")


def milliseconds(instant: datetime) -> int:
    """Return a time in epoch milliseconds, rounded down."""
    return (instant - _EPOCH) // timedelta(milliseconds=1)
