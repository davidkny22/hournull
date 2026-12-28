# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check TOML values without quoting their contents in diagnostics."""

import re
from collections.abc import Mapping
from dataclasses import MISSING, fields
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import Agent, Auth, Idp, Scope, Server, Source, Store, Table


def freeze(value: object) -> object:
    """Return a copy of parsed TOML whose tables and arrays cannot be changed."""
    if isinstance(value, dict):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return tuple(freeze(v) for v in value)
    return value


class Parser:
    """Turn parsed TOML into settings and collect a message for each problem in `errors`.

    Relative paths start at `root`.
    """

    def __init__(self, root: Path):
        self.root = root
        self.errors: list[str] = []

    def table(self, name: str, value: object) -> Table:
        """Return the value if it is a table. Otherwise add an error and return an empty table."""
        if isinstance(value, dict):
            return value
        self.errors.append(f"{name} must be a table.")
        return {}

    def keys(self, name: str, table: Table, allowed: set[str]) -> None:
        """Add an error for each key of the table that is not allowed."""
        for key in table:
            if key not in allowed:
                self.errors.append(
                    f"{name}{key} is an unknown setting. Correct its name or remove it."
                )

    def record[T: (Agent, Auth, Idp, Scope, Server, Source, Store)](
        self, cls: type[T], name: str, value: object
    ) -> T:
        """Return the settings of one table as an instance of `cls`.

        Add an error for each setting that is unknown, missing or of the wrong type.
        """
        table = self.table(name, value)
        self.keys(name + ".", table, {f.name for f in fields(cls)})
        args: dict[str, Any] = {}
        for f in fields(cls):
            key = f"{name}.{f.name}"
            if f.type is Idp:
                args[f.name] = self.record(Idp, key, table.get(f.name, {}))
            elif f.name == "scope_map":
                mapping = self.table(key, table.get(f.name, {}))
                for claim, scope in mapping.items():
                    if not isinstance(scope, str) or not scope:
                        self.errors.append(f"{key}.{claim} must name a scope.")
                args[f.name] = MappingProxyType(mapping)
            elif f.name not in table and f.default is MISSING:
                self.errors.append(f"{key} is required.")
                args[f.name] = ""
            else:
                raw = table.get(f.name, f.default)
                if isinstance(raw, Path):
                    raw = str(raw)
                if f.name not in table and raw is None:
                    continue
                if isinstance(raw, tuple):
                    raw = list(raw)
                args[f.name] = self.convert(key, raw, f.type, f.default)
        return cls(**args)

    def convert(self, key: str, raw: object, kind: object, default: object) -> object:
        """Return a setting as the type its field declares.

        Record invalid array items and empty names. For a type mismatch, record an error and
        return the default or an empty string.
        """
        if kind == tuple[str, ...]:
            if isinstance(raw, list):
                for index, item in enumerate(raw):
                    if not isinstance(item, str) or not item.strip():
                        self.errors.append(f"{key}[{index}] must be a non-empty string.")
                return tuple(raw)
            expected = "an array of strings"
        elif kind in (Path, Path | None):
            if isinstance(raw, str):
                if not raw and kind != Path:
                    return None
                try:
                    return (self.root / raw).resolve()
                except (OSError, ValueError, RuntimeError):
                    self.errors.append(f"{key} must be a valid path.")
                    return default
            expected = "a path string"
        elif type(raw) is kind:
            if key.rsplit(".", 1)[-1] in {"id", "scope", "dataset"} and not str(raw).strip():
                self.errors.append(f"{key} must be a non-empty name.")
            return raw
        else:
            expected = "a boolean" if kind is bool else "an integer" if kind is int else "a string"
        self.errors.append(f"{key} must be {expected}.")
        return "" if default is MISSING else default

    def named[T: (Source, Scope)](self, cls: type[T], name: str, value: object) -> Mapping[str, T]:
        """Return the settings of each named table, such as [scopes.reader], by name."""
        result: dict[str, T] = {}
        for key, item in self.table(name, value).items():
            if not re.fullmatch(r"[a-z0-9_-]+", key):
                self.errors.append(
                    f"{name}.{key!a} must have a name containing only a-z, 0-9, - and _."
                )
            result[key] = self.record(cls, f"{name}.{key}", item)
        return MappingProxyType(result)
