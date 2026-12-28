# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Write calls to an audit log and read them back."""

import json

from hournull.audit import audit_result
from hournull.server.results import item


def send(root, number=0):
    """Record one call and return its result."""
    result = item({"rows": [{"id": number}], "truncated": False})
    return audit_result(
        root,
        agent="bot",
        client="client",
        address="127.0.0.1",
        login="stdio",
        tool="search_events",
        parameters={"limit": number + 1},
        result=result,
    )


def write(root, count):
    """Record `count` calls and check that each result is returned."""
    for i in range(count):
        assert json.loads(send(root, i)["text"])["rows"] == [{"id": i}]


def records(root):
    """Return the events of all audit files in order."""
    return [
        json.loads(line)
        for path in sorted(root.glob("*.jsonl"))
        for line in path.read_bytes().splitlines()
    ]
