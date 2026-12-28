# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that every line of the key=value logs in the public data can be parsed."""

import os
from pathlib import Path

import pytest

from hournull.intake import open_records
from hournull.packs.pairs import kv


@pytest.mark.slow
@pytest.mark.parametrize("source", ["winregistry", "fgt_utm", "fgt_event"])
def test_logs(source):
    root = os.getenv("HOURNULL_TEST_DATA")
    if not root:
        pytest.skip("Set HOURNULL_TEST_DATA to the folder that hournull datasets fetch fills.")
    count = refused = 0
    with open_records(Path(root) / "botsv1" / f"botsv1.{source}.json.gz") as (_, records):
        for record in records:
            count += 1
            refused += int(
                record.malformed is not None
                or not isinstance(record.payload, str)
                or kv(record.payload) is None
            )
    print(source, count, refused)
    assert count and not refused
