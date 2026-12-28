# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare each published record with its source fixture."""

import json
from collections import Counter
from pathlib import Path

import duckdb

import hournull
from hournull import ocsf
from hournull.packs import load_packs

from .paths import INGEST, mutation, run
from .samples import examples
from .test_intake import counts

COLUMNS = ["src_ip", "dst_ip", "user", "host", "process", "url", "domain", "file_hash", "action"]


def test_shipped_packs(tmp_path, monkeypatch):
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    folder = tmp_path / "logs"
    folder.mkdir()
    expected = {}
    sizes = Counter()
    for name, (raw, answer) in examples():
        sizes[name] += 1
        file = folder / f"{name}-{sizes[name]}"
        file.write_text(raw + "\n", encoding="ascii")
        key = json.dumps(answer[0], sort_keys=True)
        assert key not in expected
        expected[key] = (file, answer)
    assert set(sizes) == {p.name for p in load_packs()}
    assert all(size >= 5 for size in sizes.values())
    if mutation("mapping"):
        source = Path(hournull.__file__).parent / "data" / "packs" / "suricata-eve.yaml"
        packs = tmp_path / "packs"
        packs.mkdir()
        (packs / source.name).write_text(
            source.read_text().replace("src_endpoint.ip: &src", "src_endpoint.name: &src", 1)
        )
    output = run(tmp_path, *INGEST, "logs", hook=mutation("disconnect_intake"))
    for file, _ in expected.values():
        assert counts(Path("logs") / file.name, 1, 0, 1, 0, 0, 1, 1, 0) in output.splitlines(), (
            file.name
        )
    parts = str(tmp_path / "hournull-data" / "dataset=*" / "class=*" / "date=*" / "*.parquet")
    differences = []
    with duckdb.connect() as db:
        rows = db.read_parquet(parts, hive_partitioning=False)
        keys = rows.columns
        for values in rows.fetchall():
            row = dict(zip(keys, values, strict=True))
            event = json.loads(row["event"])
            assert not ocsf.validate(event)
            key = json.dumps(event, sort_keys=True)
            assert key in expected, event
            file, (answer, instant, columns, observed, flags) = expected.pop(key)
            assert event == answer, file.name
            assert row["time"] == instant, file.name
            assert row["dataset"] == "web", file.name
            assert row["class_uid"] == event["class_uid"], file.name
            assert row["activity_id"] == event["activity_id"], file.name
            assert {k: row[k] for k in COLUMNS} == dict.fromkeys(COLUMNS) | columns, file.name
            assert row["observed"] == observed, file.name
            if row["flagged"] != flags:
                differences.append((file.name, row["flagged"], flags))
    assert not differences, str(differences)
    assert not expected
