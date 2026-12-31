# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""List log files and identify folders that could not be read."""

import os
import stat
import sys
from pathlib import Path

from hournull.shared_files import gone, missing


def scan(directory: Path) -> tuple[list[Path], set[Path]]:
    """Return the files below a directory and the folders that could not be listed.

    Follow links to folders, but read each real folder once, and through a link only when nothing
    else leads to it. A subfolder that disappears during the scan is not an error.
    """
    unavailable: set[Path] = set()

    def failed(error: OSError) -> None:
        path = Path(error.filename) if error.filename else directory
        if path == directory or not gone(error, path):
            unavailable.add(path)

    files = []
    seen: set[str] = set()
    waiting = [str(directory)]
    for start in waiting:
        real = os.path.realpath(start)
        for root, folders, names in os.walk(start, onerror=failed):
            place = os.path.normcase(
                os.path.normpath(os.path.join(real, root[len(start) :].lstrip(os.sep)))
            )
            if place in seen:
                folders.clear()
                continue
            seen.add(place)
            files += [Path(root, name) for name in names]
            links = {name for name in folders if _is_link(os.path.join(root, name))}
            # The loop comes to them once every folder that needs no link is read.
            waiting += [os.path.join(root, name) for name in sorted(links)]
            folders[:] = [name for name in folders if name not in links]
    return files, unavailable


def _is_link(path: str) -> bool:
    return os.path.islink(path) or os.path.isjunction(path)


def details(path: Path) -> os.stat_result | None:
    """Return the size and times of a listed name, or None if it is not a file.

    A name that disappeared or a broken link is not a file. Raise OSError when the system does not
    say, as for a path that is too long or a file server that cannot be reached.
    """
    # Path.is_file answers False to a refusal on Python 3.14 and later, which would hide the file.
    try:
        info = path.stat()
    except OSError as exc:
        if not missing(exc, path):
            raise
        return None
    return info if stat.S_ISREG(info.st_mode) else None


def is_open(path: Path) -> bool:
    """Return whether the folder of a listed name lets hournull look at the name itself."""
    try:
        path.lstat()
    except OSError:
        return False
    return True


def warn(folders: set[Path]) -> None:
    """Print a warning for each folder that could not be listed or opened."""
    for path in sorted(folders):
        print(
            f"hournull could not read folder {str(path)!a}. "
            "Check that it exists and that you may list and enter it. "
            "On macOS and Linux, chmod u+rx allows both.",
            file=sys.stderr,
        )
