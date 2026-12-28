# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that the byte limit counts events across files, and that the files share one commit."""

import json
from pathlib import Path

from hournull.cli import main
from hournull.intake import batch
from hournull.store import DuckDBBackend

COMMAND = ["ingest", "--dataset", "web", "--pack", "local", "logs"]


def test_shared_byte_limit(logs, monkeypatch):
    stages = []
    original = DuckDBBackend.stage

    def stage(self, dataset, events):
        stages.append([e.event["message"] for e in events])
        return original(self, dataset, events)

    monkeypatch.setattr(DuckDBBackend, "stage", stage)

    def line(msg):
        return json.dumps({"at": "2020-01-01T00:00:00Z", "msg": msg}) + "\n"

    # Measure one stored event, then force a flush exactly at two equal-length events.
    (logs / "a").write_text(line("a"))
    assert main(["ingest", "--dataset", "sample", "--pack", "local", "logs"]) == 0
    import duckdb

    width = (
        duckdb.read_parquet("hournull-data/dataset=sample/class=*/date=*/*.parquet")
        .project("octet_length(encode(event::VARCHAR))")
        .fetchall()[0][0]
    )
    stages.clear()
    monkeypatch.setattr(batch, "BYTE_LIMIT", 2 * width, raising=False)
    (logs / "b").write_text(line("b") + line("c") + line("d") + line("e"))
    assert main(COMMAND) == 0
    assert stages == [["a"], ["b"], ["c", "d"], ["e"]]
    records = [
        json.loads(s) for s in Path("hournull-data/_ingested.jsonl").read_bytes().splitlines()
    ]
    assert [len(r["files"]) for r in records if r["dataset"] == "web"] == [2]
