# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find registered components and the files of packs, questions and datasets."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from importlib.metadata import EntryPoint, entry_points
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from hournull.shared_files import find, is_dir, is_file

if TYPE_CHECKING:
    from .config.schema import Components

_PACKAGE = Path(__file__).parent
_KINDS = ("packs", "questions", "datasets")
with (_PACKAGE / "builtins.toml").open("rb") as stream:
    _reserved: dict[str, list[str]] = tomllib.load(stream)


class Registry:
    """Find the components that installed packages register for hournull.

    `errors` holds a message for each name that is reserved or registered twice.
    """

    groups = tuple(_reserved)

    def __init__(self) -> None:
        self._entries: dict[str, dict[str, EntryPoint]] = {group: {} for group in self.groups}
        problems = []
        for point in entry_points():
            group = point.group.removeprefix("hournull.")
            if not point.group.startswith("hournull.") or group not in self.groups:
                continue
            name = point.name
            if (group == "verifiers" and name in {"token", "idp", "stdio"}) or (
                name in _reserved[group]
                and (point.dist is None or point.dist.name.lower() != "hournull")
            ):
                problems.append(
                    f"{point.group}.{name} is reserved by hournull. "
                    "Rename the entry point in its package."
                )
            elif name in self._entries[group]:
                problems.append(
                    f"{point.group}.{name} is registered more than once. "
                    "Uninstall one of the packages or rename its entry point."
                )
            else:
                self._entries[group][name] = point
        self.errors = tuple(problems)

    def names(self, group: str) -> tuple[str, ...]:
        """Return the names in a group, with those from other packages before the built-in ones."""
        builtins = _reserved[group]
        outside = sorted(self._entries[group].keys() - set(builtins))
        return (*outside, *builtins)

    def build(
        self,
        group: str,
        name: str,
        components: Components,
        *,
        provider: str | None = None,
        model: str | None = None,
        params: Mapping[str, object] | None = None,
    ) -> object:
        """Create a component from its settings table.

        A model also needs `provider` and `model`. Raise ValueError if one of them is missing, if
        the component is not installed or if `errors` is not empty.
        """
        if self.errors:
            raise ValueError("\n".join(self.errors))
        point = self._entries[group].get(name)
        if point is None:
            raise ValueError(
                f"No installed package provides hournull.{group}.{name}. "
                "Check the name or install the package."
            )
        table = components.get(group, {}).get(name, MappingProxyType({}))
        factory = point.load()
        if group == "models":
            if provider is None or model is None:
                raise ValueError("A model factory requires provider and model.")
            return factory(table, provider=provider, model=model, params=dict(params or {}))
        return factory(table)


class UnreadableFolder(OSError):
    """A folder in HOURNULL_PATH is missing or cannot be read. The message is safe to show."""


def files(kind: Literal["packs", "questions", "datasets"]) -> tuple[Path, ...]:
    """Return the files of a kind from the folders in HOURNULL_PATH, then from hournull itself.

    If two files have the same relative path, return only the first. Raise UnreadableFolder when a
    folder in HOURNULL_PATH holds none of the three kinds, when the system does not list a folder or
    when it gives no answer about a file.
    """
    roots = [Path(path) for path in os.environ.get("HOURNULL_PATH", "").split(os.pathsep) if path]
    found: dict[Path, Path] = {}
    for root in [*roots, _PACKAGE / "data"]:
        folder = root / kind
        try:
            # A share that is not connected is missing or, on Linux, often an empty folder.
            if root in roots and not any(is_dir(root / name) for name in _KINDS):
                raise UnreadableFolder(
                    f"HOURNULL_PATH names {str(root)!a}, and hournull found no folder packs, "
                    "questions or datasets there. Check that its drive or file server is "
                    "connected. If you no longer need the folder, take it out of HOURNULL_PATH. "
                    "An import then also deletes the old logs that only its dataset lists protect "
                    "from retention_days."
                )
            listed = [file for file in sorted(find(folder, "**/*")) if is_file(file)]
        except UnreadableFolder:
            raise
        except OSError as exc:
            advice = ", or take its folder out of HOURNULL_PATH" if root in roots else ""
            raise UnreadableFolder(
                f"hournull could not read {str(exc.filename or folder)!a}. Check that its drive "
                "answers, that you may open it and that its path is not too long for "
                f"Windows{advice}."
            ) from exc
        for file in listed:
            found.setdefault(file.relative_to(folder), file)
    return tuple(found.values())
