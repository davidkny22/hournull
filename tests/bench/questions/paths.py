# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Follow the `typed_path` of a question and check that it shows every possible target."""

import json

from hournull.server.tools import call_tool
from tests.acceptance.bench_paths import replay


def follow(reader, scope, q):
    """Return the rows and the total of each step in the question's `typed_path`."""
    calls = 0
    pages, totals = [], []
    whole = set()
    for step in q.typed_path:
        path = replay({"id": q.id, "typed_path": [step]})
        response = None
        while True:
            try:
                tool, args = path.send(response)
            except StopIteration as done:
                rows, _, _, last = done.value
                break
            calls += 1
            assert calls <= 100, f"{q.id} needs more than 100 calls."
            response = json.loads(call_tool(reader, scope, tool, args)["text"])
            assert "code" not in response and "reason" not in response, (q.id, response)
        pages.append(rows)
        totals.append(last.get("total_matched"))
        if not step["args"].get("fields"):
            whole.update(row["hz_event_id"] for row in rows if "event" in row)
    with reader._instance(scope) as (db, _):
        targets = {str(uid) for (uid,) in db.execute(q.plant_events_query).fetchall()}
    assert targets and targets <= whole, (q.id, targets - whole)
    return pages, totals
