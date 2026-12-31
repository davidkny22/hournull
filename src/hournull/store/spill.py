# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Name the temporary folders of one server, and remove those of servers that were killed."""

import shutil
from contextlib import AbstractContextManager, suppress
from pathlib import Path
from uuid import uuid4

from .locks import Busy, exclusive


def _remove_leftovers(spill: Path) -> None:
    for path in spill.glob("hournull-*.lock"):
        with suppress(Busy, OSError):
            with exclusive(path):
                for folder in spill.glob(f"*/{path.stem}-*"):
                    shutil.rmtree(folder, ignore_errors=True)
            # What could not be removed keeps its lock file, so the next server tries it again.
            if not any(spill.glob(f"*/{path.stem}-*")):
                path.unlink(missing_ok=True)


def claim(spill: Path) -> tuple[str, AbstractContextManager[None]]:
    """Return the start of the folder names of this process and the lock that marks them as in use.

    Keep a reference to the lock. It is free again without one, or when the process ends. First
    remove the folders whose lock is free, since DuckDB cannot do it when its process is killed.
    """
    name = f"hournull-{uuid4()}"
    path = spill / f"{name}.lock"
    lock = exclusive(path)
    try:
        # A lock file is free for a moment before its server locks it. So one server at a time
        # looks for free ones and adds its own.
        with exclusive(spill / "hournull.lock", wait=True):
            _remove_leftovers(spill)
            lock.__enter__()
    except OSError:
        # The drive offers no locks. Without a lock file, no other server removes these folders.
        with suppress(OSError):
            path.unlink(missing_ok=True)
    return name, lock
