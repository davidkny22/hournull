# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Share an open reader across the publication and query checks."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import cast

from hournull.config import Config
from hournull.plugins import Registry
from hournull.store.contract import Backend, ReadHandle, Row, StageReceipt


def backend(config: Config) -> Backend:
    """Open the storage backend that the configuration names.

    Raise ValueError if no installed package provides it.
    """
    name = config.store.backend
    components = config.components
    if name == "duckdb":
        components = {"backends": {"duckdb": {"path": str(config.store.path)}}}
    return cast(Backend, Registry().build("backends", name, components))


@dataclass
class Session:
    """The store under test, with what one check leaves for the next.

    config is the path of the configuration file, or None. audit is the folder of the audit log.
    """

    store: Backend
    reader: ReadHandle
    config: Path | None
    audit: Path
    receipts: list[StageReceipt] = field(default_factory=list)
    replies: dict[str, Row] = field(default_factory=dict)

    def command(self, action: str) -> list[str]:
        """Return the Python arguments that run one worker action, either stage or serve."""
        return [
            "-m",
            "hournull.conformance.worker",
            action,
            str(self.config or ""),
            str(self.audit),
        ]


def equal(label: str, actual: object, expected: object) -> None:
    """Raise AssertionError with the label and both values if they differ."""
    if actual != expected:
        raise AssertionError(f"{label} expected {expected!a}, got {actual!a}.")
