# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that sampled records from the downloaded public logs produce valid events."""

import os
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path

import pytest

from hournull import ocsf
from hournull.intake import open_records
from hournull.packs import convert, load_packs, milliseconds


@pytest.mark.slow
@pytest.mark.parametrize(
    "source", ["Sysmon", "winregistry", "-System", "-Application", "-Security", "invictus-aws"]
)
def test_exports(source):
    root = os.getenv("HOURNULL_TEST_DATA")
    if not root:
        pytest.skip("Set HOURNULL_TEST_DATA to the folder that hournull datasets fetch fills.")
    root = Path(root)
    aws = source == "invictus-aws"
    paths = sorted((root / source).glob("*.json") if aws else root.glob(f"bots*/*{source}*.gz"))
    assert paths
    packs = load_packs()
    totals = defaultdict(Counter)
    issues = Counter()
    first = {}
    for path in paths:
        with open_records(path) as (_, records):
            sample = records
            if source == "Sysmon":
                sample = islice(records, 9, None, 10)
            if source == "-Security":
                sample = islice(records, 200000)
            for record in sample:
                assert not record.malformed
                conversion = convert(record, packs)
                assert conversion.status == "converted"
                (ev,) = conversion.events
                key = (ev.class_name, ev.activity or "Unknown")
                row = totals[key]
                row["records"] += 1
                row["events"] += 1
                assert not ev.rejection
                event = ev.event
                event["time"] = milliseconds(ev.instant)
                ocsf.fill(
                    event,
                    class_name=ev.class_name,
                    activity=ev.activity,
                    pack=conversion.pack.name,
                    ocsf_version=conversion.pack.ocsf_version,
                    original_time=ev.original_time,
                )
                before = len(event.get("unmapped", {}))
                problems = ocsf.salvage(event, ev.sources, failed=ev.failed)
                after = event.get("unmapped", {})
                row["salvaged"] += len(after) - before
                for entry in list(after.values())[before:]:
                    issues["salvaged", entry["name"]] += 1
                row["rejected"] += bool(problems)
                for problem in problems:
                    issues[key, problem] += 1
                    first.setdefault((key, problem), (path.name, record.source_line))
    print(source, "records events rejected salvaged")
    for route, row in sorted(totals.items()):
        print(*route, *(row[k] for k in ("records", "events", "rejected", "salvaged")))
    for issue, count in issues.items():
        print(issue, count, first.get(issue))
    assert totals and not issues
