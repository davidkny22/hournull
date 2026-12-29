# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""List log files and identify folders that could not be read."""

import errno
import os
import stat
import sys
from pathlib import Path

# Unless its support for long paths is on, Windows reports a folder whose path has this length as
# missing, with the code for a missing folder, and a file from 260 on. It counts UTF-16 units, two
# for an emoji.
_LONG = 256

# Windows gives these codes when it cannot reach a file server or finds no share of that name.
_NO_SERVER = (53, 67)


def _gone(error: OSError, path: Path) -> bool:
    """Return whether a name disappeared. Windows also calls some names missing that are there."""
    code = getattr(error, "winerror", None)
    units = len(os.path.abspath(path).encode("utf-16-le", "surrogatepass")) // 2
    hidden = code in _NO_SERVER or (code == 3 and units >= _LONG)
    return error.errno == errno.ENOENT and not hidden


def scan(directory: Path) -> tuple[list[Path], set[Path]]:
    """Return the files below a directory and the folders that could not be listed.

    A subfolder that disappears during the scan is not an error.
    """
    unavailable: set[Path] = set()

    def failed(error: OSError) -> None:
        path = Path(error.filename) if error.filename else directory
        if path == directory or not _gone(error, path):
            unavailable.add(path)

    files = [
        Path(root, name) for root, _, names in os.walk(directory, onerror=failed) for name in names
    ]
    return files, unavailable


# Windows gives these codes for a link to an invalid name and for a link that leads to itself.
_LEADS_NOWHERE = (123, 1921)


def details(path: Path) -> os.stat_result | None:
    """Return the size and times of a listed name, or None if it is not a file.

    A name that disappeared or a broken link is not a file. Raise OSError when the system does not
    say, as for a path that is too long or a file server that cannot be reached.
    """
    # Path.is_file answers False to a refusal on Python 3.14 and later, which would hide the file.
    try:
        info = path.stat()
    except OSError as exc:
        nowhere = getattr(exc, "winerror", None) in _LEADS_NOWHERE
        nowhere = nowhere or exc.errno in (errno.ENOTDIR, errno.ELOOP)
        if not nowhere and not _gone(exc, path):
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
