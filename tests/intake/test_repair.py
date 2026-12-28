# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that repairs keep literal names and scale with the number of answers."""

import sys
from datetime import datetime

import pytest

from hournull.packs import ConvertedEvent

from .test_records import STAMP, ingest


def route(logs, body):
    """Replace the local route with the supplied mapping."""
    path = logs.parent / "packs/local.yaml"
    path.write_text(path.read_text().split("  - class:")[0] + body)


DNS = """  - class: dns_activity
    activity: response
    map:
      time: {from: at, parse: iso8601}
      src_endpoint.ip: {from: client}
      answers: {from: replies}
"""


def test_literal_index(logs):
    route(logs, DNS)
    valid = dict(type="A", rdata="192.0.2.7")
    record = {
        "at": "2026-01-05T09:00:00Z",
        "client": "192.0.2.1",
        "replies": [{"type": "SRV", "flag_ids": [False], "flag_ids.0": "evil.example"}, valid],
    }
    (row,) = ingest(logs, record)
    assert row["event"]["answers"] == [valid]
    assert "unmapped" in row["flagged"]
    assert row["event"]["unmapped"] == {
        "f1": dict(name="replies.0.flag_ids.0", value=False),
        "f2": dict(name="replies.0.type", value="SRV"),
        "f3": dict(name="replies.0.flag_ids.0", value="evil.example"),
    }


def test_nested_literal_names(logs):
    route(
        logs,
        """  - class: osint_inventory_info
    map:
      time: {from: at, parse: iso8601}
      osint: {from: items}
""",
    )
    item = {
        "answers": [{"flag_ids": [False, 1]}],
        "answers.0.flag_ids.0": "nested",
        "query": {"hostname": "inner"},
        "query.hostname": "sibling",
        "": "empty",
    }
    (row,) = ingest(logs, {"at": STAMP, "items": [item], "items.0.answers": "literal"})
    assert row["event"]["osint"] == []
    assert row["event"]["unmapped"] == {
        "f1": dict(name="items.0.answers", value="literal"),
        "f2": dict(name="items.0.answers.0.flag_ids.0", value=False),
        "f3": dict(name="items.0.answers.0.flag_ids.1", value=1),
        "f4": dict(name="items.0.answers.0.flag_ids.0", value="nested"),
        "f5": dict(name="items.0.query", value='{"hostname":"inner"}'),
        "f6": dict(name="items.0.query.hostname", value="sibling"),
        "f7": dict(name="items.0.", value="empty"),
    }


def convert(raw, export):
    """Name each reply separately, as a team's converter can do."""
    answers = raw["replies"]
    paths = tuple(f"answers.{i}.type" for i in range(len(answers)))
    yield ConvertedEvent(
        dict(answers=answers, src_endpoint=dict(ip=raw["client"])),
        raw["at"],
        datetime.fromisoformat(raw["at"]),
        "dns_activity",
        flagged=paths,
        sources={path: f"replies.{i}.type" for i, path in enumerate(paths)},
    )


def work(logs, record, module):
    """Count executed lines in the repair code independently of processor speed."""
    count = 0

    def trace(frame, event, arg):
        nonlocal count
        if frame.f_globals.get("__name__") != module:
            return None
        if event == "line":
            count += 1
        return trace

    previous = sys.gettrace()
    try:
        sys.settrace(trace)
        rows = ingest(logs, record)
    finally:
        sys.settrace(previous)
    expected = len(record["replies"]) // 2 if module == "hournull.intake.flags" else 0
    assert any(len(row["event"]["answers"]) == expected for row in rows)
    assert any(
        len(row["event"]["unmapped"]) == (expected or 3 * len(record["replies"])) for row in rows
    )
    if expected:
        assert any(f"answers.{expected - 1}.type" in row["flagged"] for row in rows)
        assert all(f"answers.{expected}.type" not in row["flagged"] for row in rows)
    return count


@pytest.mark.parametrize("kind", ["whole", "indexed", "flags"])
def test_repair_work(logs, kind):
    if kind == "indexed":
        path = logs.parent / "packs/local.yaml"
        path.write_text(path.read_text().split("routes:")[0] + f"converter: {__name__}:convert\n")
    else:
        route(logs, DNS + ("    flagged: [answers.*.type]\n" if kind == "flags" else ""))
    module = "hournull.ocsf.salvage" if kind == "whole" else "hournull.intake.flags"

    def measure(size):
        if kind == "whole":
            replies = [dict(type="SRV", flag_ids=[False, 1])] * size
        else:
            replies = [dict(type="A", rdata="host"), dict(type="SRV")] * size
        return work(logs, dict(at=STAMP, client="192.0.2.1", replies=replies), module)

    # Eight times the input gives 64 times the quadratic work. Allow twice linear growth.
    small = measure(128)
    assert 0 < measure(1024) <= 16 * small
