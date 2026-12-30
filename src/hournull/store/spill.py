# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Name the temporary folders of one server, and remove those of servers that were killed."""

import shutil
from contextlib import AbstractContextManager, suppress
from pathlib import Path
from uuid import uuid4

from .locks import Busy, exclusive


def claim(spill: Path) -> tuple[str, AbstractContextManager[None]]:
    """Return the start of the folder names of this process and the lock that marks them as in use.

    Keep a reference to the lock. It is free again without one, or when the process ends. First
    remove the folders whose lock is free, since DuckDB cannot do it when its process is killed.
    """
    for path in spill.glob("hournull-*.lock"):
        with suppress(Busy, OSError):
            with exclusive(path):
                for folder in spill.glob(f"*/{path.stem}-*"):
                    shutil.rmtree(folder, ignore_errors=True)
            path.unlink(missing_ok=True)
    name = f"hournull-{uuid4()}"
    lock = exclusive(spill / f"{name}.lock")
    # Without a lock, no other server removes these folders, not even after this one was killed.
    with suppress(Busy, OSError):
        lock.__enter__()
    return name, lock
