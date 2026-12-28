# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep events in Parquet files that never change, and query them with DuckDB."""

from collections.abc import Iterable
from pathlib import Path

from hournull.config.schema import Store, Table

from . import writer
from .contract import ContextRecord, StageReceipt
from .contract import StoredEvent as StoredEvent
from .reader import Reader
from .writer import validate_dataset_name as validate_dataset_name


class DuckDBBackend:
    """Store events and context as Parquet files in one folder."""

    name = "duckdb"
    capabilities = frozenset({"sql"})

    def __init__(self, path: Path):
        self.root = path.resolve()

    def stage(self, dataset: str, events: Iterable[writer.Event]) -> StageReceipt:
        """Write events to files that readers do not see yet, and return a receipt.

        Raise ValueError if the dataset name or an event class is invalid.
        """
        return writer.stage(self.root, dataset, events)

    def publish(self, staged: list[str]) -> None:
        """Let readers see the staged files. Publishing a file twice adds nothing."""
        writer.publish(self.root, staged)

    def replace_context(self, dataset: str, records: Iterable[ContextRecord]) -> None:
        """Replace all context records of a dataset."""
        writer.replace_context(self.root, dataset, records)

    def open_readonly(self, variant: str = "clean", snapshot: Path | None = None) -> Reader:
        """Return a reader of the clean logs or a poisoned variant.

        With `snapshot`, read only the files listed in that JSON file.
        """
        return Reader(self.root, variant, snapshot)


def factory(table: Table) -> DuckDBBackend:
    """Create the built-in store from its settings table."""
    return DuckDBBackend(Path(str(table.get("path", Store().path))))
