# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Measure the importer's peak in a fresh process, separate from the test runner."""

import gzip
import json
import subprocess
import sys
from pathlib import Path

import duckdb
import pytest


@pytest.mark.slow
def test_wide_events(logs):
    # Keep the large message in the JSON, separate from the indexed columns.
    pack = Path("packs/local.yaml")
    pack.write_text(pack.read_text().replace("observables: {host: message}", "observables: {}"))
    count = 50_000
    line = b'{"at":"2020-01-01T00:00:00Z","msg":"' + b"x" * (60 * 1024) + b'"}\n'
    with gzip.open(logs / "large.gz", "wb", compresslevel=1) as stream:
        for i in range(count):
            if i == count // 2:
                stream.write(line.replace(b"x" * (60 * 1024), b"y" * (10 * 1024 * 1024)))
            else:
                stream.write(line)
    result = subprocess.run(  # noqa: S603
        [
            sys.executable,
            str(Path(__file__).resolve()),
            "ingest",
            "--dataset",
            "web",
            "--pack",
            "local",
            "logs",
        ],
        timeout=600,
        capture_output=True,
        text=True,
        check=True,
    )
    print(result.stdout, flush=True)
    assert f"Events produced {count}, written {count}, rejected 0." in result.stdout
    root = Path("hournull-data")
    journal = json.loads((root / "_ingested.jsonl").read_bytes())
    assert len(journal["files"]) == 1
    assert len(journal["staged"]) > 1
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").count(
        "*"
    ).fetchall() == [(count,)]


if __name__ == "__main__":
    from test_volume import peak_bytes

    from hournull.cli import main

    status = main()
    print(peak_bytes())
    sys.exit(status)
