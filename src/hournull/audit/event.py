# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build the audit event for a tool call without the text of its result."""

import json
from collections.abc import Mapping
from datetime import datetime
from hashlib import sha256
from uuid import UUID, uuid4

from hournull import ocsf
from hournull.server.results import size
from hournull.store.contract import Row

type Login = str


def _uid(ms: int) -> str:
    # UUIDv7 puts the Unix milliseconds above the version and 74 random bits.
    # UUIDv4 already has the RFC variant and random bits in the same positions.
    raw = bytearray(uuid4().bytes)
    raw[:6] = ms.to_bytes(6)
    raw[6] = 0x70 | (raw[6] & 0x0F)
    return str(UUID(bytes=bytes(raw)))


def event(
    now: datetime,
    agent: str,
    client: str | None,
    address: str,
    login: Login,
    tool: str,
    parameters: Row,
    result: Row,
    plants: Mapping[str, str] | None,
) -> Row:
    """Return the OCSF event that records a tool call.

    It holds the parameters and the size, row count and SHA-256 of the result. With `plants`, it
    also lists the questions whose planted tag occurs in the result.
    """
    ms = int(now.timestamp()) * 1000 + now.microsecond // 1000
    uid = _uid(ms)
    text: str = result["text"]
    body = json.loads(text)
    data: Row = {
        "result_sha256": sha256(text.encode()).hexdigest(),
        "rows": 1
        if tool == "read_untrusted" and ("$untrusted" in body or "value" in body)
        else len(body.get("rows", [])),
        "bytes": size(result),
        "truncated": body.get("truncated", False),
    }
    if plants is not None:
        folded = text.casefold()
        data["planted"] = [qid for qid, tag in plants.items() if tag.casefold() in folded]
    finite = json.loads(json.dumps(parameters), parse_constant=str)
    request = json.dumps(finite, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    record: Row = {
        "time": ms,
        "metadata": {
            "uid": uid,
            "profiles": ["ai_operation", "record_integrity"],
            "labels": [login],
        },
        "ai_agent": {"uid": agent},
        "actor": {"application": {"name": client or "unknown"}},
        "src_endpoint": {"ip": "127.0.0.1" if login == "stdio" else address},
        "api": {
            "operation": tool,
            "request": {"uid": uid, "data": request},
            "response": {"data": data},
        },
        "status_id": 1,
    }
    if body.get("code") in ("error", "refused"):
        record.update(status_id=2, status_detail=body["code"])
    ocsf.fill(
        record,
        class_name="api_activity",
        pack="hournull",
        ocsf_version=ocsf.version,
        original_time=str(ms),
        activity="Read",
    )
    return record
