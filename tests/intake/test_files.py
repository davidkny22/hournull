# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the published datasets against independent record counts."""

import os
from itertools import islice
from pathlib import Path

import pytest
import yaml

from hournull.intake import open_records
from hournull.plugins import Registry
from tests.reference import reference

pytestmark = pytest.mark.slow


@pytest.fixture(scope="module")
def cache():
    root = os.getenv("HOURNULL_TEST_DATA")
    if not root:
        pytest.skip("Set HOURNULL_TEST_DATA to the folder that hournull datasets fetch fills.")
    return Path(root)


def exports(cache, dataset):
    folder = Path(__file__).parents[2] / "src/hournull/data/datasets"
    manifest = yaml.safe_load((folder / f"{dataset}.yaml").read_bytes())
    paths = [
        cache / dataset / row["url"].rsplit("/", 1)[-1]
        for row in manifest["files"]
        if row["dataset"] == dataset
    ]
    assert paths
    return paths


def test_bots(cache):
    paths = exports(cache, "botsv1")
    expected = reference["botsv1"]["records"]
    # Sample the larger exports to bound the work on the public cache.
    sample = 20_000
    registry = Registry()
    for path in paths:
        whole = path.name in expected
        count = bad = 0
        with open_records(path, registry=registry) as (reader, records):
            assert reader.name == "splunk-json-export"
            for record in islice(records, None if whole else sample):
                count += 1
                bad += record.malformed is not None
        print(path.name, count, bad)
        assert bad == 0
        assert count == expected.get(path.name, sample)


def test_cloud(cache):
    paths = exports(cache, "invictus-aws")
    registry = Registry()
    count = bad = 0
    for path in paths:
        with open_records(path, registry=registry) as (reader, records):
            assert reader.name == "json-array"
            for record in records:
                count += 1
                bad += record.malformed is not None
    print("CloudTrail", count, bad)
    assert (count, bad) == (reference["invictus-aws"]["records"], 0)
