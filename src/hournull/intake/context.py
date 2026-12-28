# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read and check the complete dataset context before replacement."""

import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

import yaml

from hournull.store.contract import ContextRecord
from hournull.yaml_reader import safe_load

with Path(__file__).with_suffix(".toml").open("rb") as stream:
    _fields = tomllib.load(stream)


class ContextError(ValueError):
    """Report locations without disclosing context values."""


def _value(name: str, value: Any) -> Any:
    if name == "time":
        try:
            instant = datetime.fromisoformat(value)
        except (ValueError, TypeError):
            raise ValueError("Supply an ISO 8601 time.") from None
        try:
            return (
                instant.replace(tzinfo=UTC) if instant.tzinfo is None else instant.astimezone(UTC)
            ).replace(tzinfo=None)
        except OverflowError:
            raise ValueError("Supply a time between the years 1 and 9999 in UTC.") from None
    if name in ("hosts", "depends_on"):
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError("Supply a list of names.")
    elif not isinstance(value, str):
        raise ValueError("Supply text.")
    return value


def records(path: Path) -> list[ContextRecord]:
    """Return the services, assets and changes of a context file.

    A time without an offset counts as UTC. Raise ContextError, which lists every invalid entry, or
    OSError when the file cannot be read.
    """
    errors: list[str] = []
    try:
        data = safe_load(path.read_bytes(), timestamps_as_text=True, errors=errors)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark else ""
        errors.append(f"The context YAML is invalid{where}.")
        raise ContextError("\n".join(errors)) from None
    except (yaml.YAMLError, RecursionError, ValueError):
        errors.append("The context YAML is invalid.")
        raise ContextError("\n".join(errors)) from None
    if not isinstance(data, dict):
        errors.append("Supply a mapping with services, assets and changes.")
        raise ContextError("\n".join(errors))
    result = []
    for key in data:
        if key not in _fields:
            errors.append(f"{key!a} is an unknown context list. Use services, assets and changes.")
    for section, allowed in _fields.items():
        rows = data.get(section)
        if not isinstance(rows, list):
            errors.append(f"{section} must be a list. Write {section}: [] when there are none.")
            continue
        kind = cast(Literal["service", "asset", "change"], section[:-1])
        for index, row in enumerate(rows, 1):
            location = f"{section}[{index}]"
            if not isinstance(row, dict):
                errors.append(f"{location} must be a mapping.")
                continue
            fields = {}
            for name, value in row.items():
                key = ascii(name)[1:-1] if isinstance(name, str) else ascii(name)
                if name not in allowed:
                    errors.append(f"{location}.{key} is an unknown key. Use {', '.join(allowed)}.")
                    continue
                try:
                    fields[name] = _value(name, value)
                except ValueError as exc:
                    errors.append(f"{location}.{key} is invalid. {exc}")
            result.append(ContextRecord(kind, **fields))
    if errors:
        raise ContextError("\n".join(errors))
    return result
