# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Remove immutable files only from their store directories."""

import stat
import sys
from pathlib import Path

from . import writer
from .layout import component


def checked(root: Path, path: Path) -> Path:
    """Return the path unchanged. Raise ValueError if a link leads it somewhere else."""
    if path.resolve() != root.resolve() / path.relative_to(root):
        raise ValueError(
            f"Store file {str(path)!a} redirects to another path. "
            "Replace the link with a regular file or folder."
        )
    return path


def remove(root: Path, path: Path, *, defer: bool = False) -> bool:
    """Delete a store file and return True.

    If permissions prevent deletion, raise PermissionError. With `defer`, print a notice and
    return False instead.
    """
    checked(root, path)
    try:
        writer._discard(path)
    except PermissionError:
        if path.exists():
            path.chmod(stat.S_IREAD)
        if not defer:
            raise
        print(f"hournull could not remove {str(path)!a}. It will try again later.", file=sys.stderr)
        return False
    writer._sync_directory(path.parent)
    writer.bump_generation(root)
    return True


def dataset_files(root: Path, name: str) -> list[Path]:
    """Return the event and context files of a dataset."""
    folder = root / f"dataset={writer.validate_dataset_name(name)}"
    return [
        *folder.glob("class=*/date=*/part-*.parquet"),
        *folder.glob("class=*/date=*/merged-*.parquet"),
        *folder.with_name(folder.name + "-context").glob("context-*.parquet"),
    ]


def remove_sources(root: Path, names: set[str]) -> None:
    """Delete the stored record IDs of the named OpenSearch sources."""
    for name in sorted(names):
        folder = checked(root, root / "_sources" / component(name))
        if folder.exists():
            for path in folder.rglob("*"):
                if path.is_file():
                    writer._discard(checked(root, path))
                    writer._sync_directory(path.parent)
