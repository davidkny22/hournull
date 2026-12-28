# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Inspect the text and audit records from a real stdio session."""

import asyncio
import json
import os
import sys

from mcp import Client, StdioServerParameters
from mcp.types import TextContent

from hournull.audit import verify
from hournull.server.results import NOTICE

from .fixture import ALL, EVENTS, MESSAGE
from .session import Session, equal


async def request(s: Session) -> None:
    """Make four tool calls on the server and keep the replies in the session."""
    transport = StdioServerParameters(
        command=sys.executable,
        args=s.command("serve"),
        env=dict(os.environ),
    )
    async with Client(transport, mode="2026-07-28", read_timeout_seconds=ALL.max_seconds) as client:
        for name, args in (
            ("search_events", {"limit": 1, "fields": ["message", "unmapped"]}),
            (
                "read_untrusted",
                {"event_id": str(EVENTS[0][1].hz_event_id), "field": "message", "offset": 1},
            ),
            ("read_untrusted", {"event_id": str(EVENTS[0][1].hz_event_id), "field": "unmapped"}),
            ("lookup_context", {"kind": "service", "key": "db"}),
        ):
            reply = await client.call_tool(name, args)
            equal(name, len(reply.content), 1)
            content = reply.content[0]
            if not isinstance(content, TextContent):
                raise TypeError("The server must return text.")
            key = "unmapped" if args.get("field") == "unmapped" else name
            s.replies[key] = json.loads(content.text)


def envelope(s: Session) -> None:
    """Check the wrapper, the notice and the cursor in the server's replies."""
    asyncio.run(asyncio.wait_for(request(s), timeout=ALL.max_seconds))
    for name, body in s.replies.items():
        equal(name, body.get("untrusted_notice"), NOTICE)
    search = s.replies["search_events"]
    first = search["rows"][0]
    equal("Cursor", search["next"], {k: first[k] for k in ("time", "hz_event_id")})
    equal(
        "Wrapped message",
        first["event"]["message"],
        {
            "$untrusted": {
                "value": MESSAGE[: ALL.shorten_chars],
                "chars": len(MESSAGE),
                "shortened": True,
                "annotation": "text addressed to an AI assistant",
            }
        },
    )
    expected = EVENTS[0][1].event["unmapped"]
    for wrapped in (first["event"]["unmapped"], s.replies["unmapped"]):
        equal("Wrapped unmapped fields", json.loads(wrapped["$untrusted"]["value"]), expected)
    equal("Full slice", s.replies["read_untrusted"]["$untrusted"]["value"], MESSAGE[1:])
    equal("Context", s.replies["lookup_context"]["rows"][0]["name"]["$untrusted"]["value"], "db")


def audit(s: Session) -> None:
    """Check that the audit log holds every call in order and can be verified."""
    expected = ["search_events", "read_untrusted", "read_untrusted", "lookup_context"]
    equal("Verified calls", verify(s.audit).count, len(expected))
    records = [
        json.loads(line)
        for file in sorted(s.audit.glob("audit-*.jsonl"))
        for line in file.read_bytes().splitlines()
    ]
    equal("Recorded operations", [r["api"]["operation"] for r in records], expected)
    for record in records:
        equal("Agent", record["ai_agent"]["uid"], "conformance")
        equal("Status", record["status_id"], 1)
