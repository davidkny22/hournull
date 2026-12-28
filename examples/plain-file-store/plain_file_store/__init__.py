# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Publish immutable JSON batches by renaming them."""

import json
from dataclasses import asdict
from pathlib import Path
from uuid import uuid4

from hournull.store.contract import StageReceipt

from .reader import Reader


class Store:
    """A store that keeps each batch of events in one JSON file.

    The setting path names the folder for the files. The default is plain-data.
    """

    name = "plain"
    capabilities = frozenset()

    def __init__(self, table):
        self.root = Path(table.get("path", "plain-data"))

    def write(self, data):
        """Write the data as JSON to a new pending file and return its path."""
        self.root.mkdir(parents=True, exist_ok=True)
        path = self.root / (uuid4().hex + ".pending")
        path.write_text(json.dumps(data, default=str), encoding="utf-8")
        return path

    def stage(self, dataset, events):
        """Write the events to a pending file, which no reader sees.

        Return a receipt with the name and the size of the file.
        """
        path = self.write([dict(asdict(e), dataset=dataset) for e in events])
        return StageReceipt([path.name], path.stat().st_size)

    def publish(self, staged):
        """Rename pending files so that readers see them. Skip files already published."""
        for name in staged:
            path = self.root / Path(name).name
            if path.suffix == ".pending" and path.exists():
                path.rename(path.with_suffix(".events"))

    def replace_context(self, dataset, records):
        """Replace every context record of the dataset."""
        target = self.root / (dataset.encode().hex() + ".context")
        self.write([asdict(r) for r in records]).replace(target)

    def open_readonly(self, variant="clean", snapshot=None):
        """Return a reader of the published files. It ignores variant and snapshot."""
        return Reader(self.root)
