# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read the events that one attempt added to the audit log."""

import json
from pathlib import Path

from hournull.audit.journal import daily
from hournull.models import Object
from hournull.shared_files import retry_permission
from hournull.store.locks import exclusive


def offsets(root: Path) -> dict[Path, int]:
    """Return the current size of each daily audit file."""
    with exclusive(root / "audit.lock", wait=True):
        return {p: retry_permission(p.stat).st_size for p in daily(root)}


def events(root: Path, uid: str, start: dict[Path, int]) -> list[Object]:
    """Return the events of agent `uid` that were written after the sizes in `start`.

    Raise OSError when a file becomes shorter during the read.
    """
    found = []
    for path, end in offsets(root).items():
        begin = start.get(path, 0)
        if begin == end:
            continue
        with path.open("rb") as stream:
            stream.seek(begin)
            while stream.tell() < end:
                line = stream.readline(end - stream.tell())
                if not line:
                    raise OSError(
                        "An audit file became shorter while hournull read it. "
                        "Keep other programs from changing "
                        "the files in server.audit_dir, then run the same command again."
                    )
                if uid.encode() in line and line.endswith(b"\n"):
                    event = json.loads(line)
                    if event["ai_agent"]["uid"] == uid:
                        found.append(event)
    return found
