# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Release a tool result only after its audit event reaches disk."""

import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

from hournull.server.results import item
from hournull.store.contract import Row

from .event import Login, event
from .journal import append
from .verification import BrokenChain, Summary, verify

__all__ = ["BrokenChain", "Login", "Summary", "audit_result", "verify"]


def audit_result(
    root: Path,
    *,
    agent: str,
    client: str | None,
    address: str,
    login: Login,
    tool: str,
    parameters: Row,
    result: Row,
    refused: bool = False,
    plants: Mapping[str, str] | None = None,
) -> Row:
    """Write a tool call to the audit log, then return its result.

    `result` is the MCP text item for the client. `plants` maps question IDs to the tags planted
    in a poisoned variant. If the write fails, log the exception and return an error item instead.
    """
    try:
        record = event(
            datetime.now(UTC), agent, client, address, login, tool, parameters, result, plants
        )
        if refused:
            record.update(status_id=2, status_detail="refused")
        append(root, record)
    except Exception:
        logging.getLogger(__name__).exception(
            "Cannot write to the audit log in %s. Check the folder's permissions and free space.",
            root,
        )
        return item({"code": "error", "reason": "The audit write failed.", "rows": []})
    return result
