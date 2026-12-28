# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Render SQL values as JSON and wrap those that could hold text from a log."""

import json
import math
from datetime import date, time
from decimal import Decimal
from typing import Any
from uuid import UUID

from hournull.config.schema import Scope
from hournull.store.sql_cells import needs_envelope

from .budget import check
from .envelope import envelope


def _nonfinite(value: Any) -> str | None:
    if isinstance(value, float) and not math.isfinite(value):
        if math.isnan(value):
            return "NaN"
        return "-Infinity" if value < 0 else "Infinity"
    if isinstance(value, Decimal) and not value.is_finite():
        if value.is_nan():
            return "NaN"
        return "-Infinity" if value.is_signed() else "Infinity"
    return None


def _text(value: Any) -> str:
    if special := _nonfinite(value):
        return special
    if isinstance(value, date | time):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="backslashreplace")
    return str(value)


def sql_json(value: Any) -> str:
    """Return a SQL value as JSON. NaN, infinities, dates and binary data become strings."""
    check()
    if isinstance(value, dict):
        return (
            "{"
            + ",".join(
                json.dumps(_text(k), ensure_ascii=False) + ":" + sql_json(v)
                for k, v in value.items()
            )
            + "}"
        )
    if isinstance(value, list | tuple):
        return "[" + ",".join(map(sql_json, value)) + "]"
    if special := _nonfinite(value):
        return json.dumps(special)
    if isinstance(value, Decimal):
        return str(value)
    return json.dumps(value, default=_text, ensure_ascii=False, allow_nan=False)


def sql_cell(value: Any, scope: Scope) -> Any:
    """Return a SQL value ready for JSON. Wrap possible log text if the scope requires it."""
    check()
    if special := _nonfinite(value):
        return special
    if not needs_envelope(value):
        return _text(value) if isinstance(value, UUID | date | time) else value
    text = sql_json(value) if isinstance(value, list | tuple | dict) else _text(value)
    return envelope(text, scope, url=None) if scope.envelope else text
