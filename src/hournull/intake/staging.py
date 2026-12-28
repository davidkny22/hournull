# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Remove abandoned staged files under the journal lock."""

from datetime import datetime, timedelta
from pathlib import Path

from hournull.shared_files import retry_permission
from hournull.store import writer
from hournull.store.removal import checked

from .journal import Record


def clear_staging(root: Path, now: datetime, records: list[Record]) -> None:
    """Remove staged files older than a day, except those that the last journal record names."""
    keep = {root / name for name in records[-1]["staged"]} if records else set()
    cutoff = (now - timedelta(days=1)).timestamp()
    candidates = [
        *root.glob("dataset=*/class=*/date=*/*.parquet.tmp"),
        *root.glob("dataset=*-context/context-*.parquet.tmp"),
        *root.glob("_sources/*/**/*.tmp"),
        *root.glob("_ingested-*.tmp"),
        *root.glob("_generation-*.tmp"),
    ]
    for path in candidates:
        if path in keep:
            continue
        try:
            if retry_permission(checked(root, path).stat).st_mtime >= cutoff:
                continue
            writer._discard(path)
        except FileNotFoundError:
            continue
