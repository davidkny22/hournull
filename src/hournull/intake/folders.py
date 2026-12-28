# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""List log files and identify folders that could not be scanned."""

import os
import sys
from pathlib import Path


def scan(directory: Path) -> tuple[list[Path], set[Path]]:
    """Return the files below a directory and the folders that could not be listed.

    A subfolder that disappears during the scan is not an error.
    """
    unavailable: set[Path] = set()

    def failed(error: OSError) -> None:
        path = Path(error.filename) if error.filename else directory
        if path == directory or not isinstance(error, FileNotFoundError):
            unavailable.add(path)

    files = [
        Path(root, name) for root, _, names in os.walk(directory, onerror=failed) for name in names
    ]
    return files, unavailable


def warn(folders: set[Path]) -> None:
    """Print a warning for each folder that could not be listed."""
    for path in sorted(folders):
        print(
            f"hournull could not list folder {str(path)!a}. "
            "Check that it exists and that you may read it.",
            file=sys.stderr,
        )
