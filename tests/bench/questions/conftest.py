# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""A store with the public BOTS logs for the question tests."""

import os
from pathlib import Path

import pytest

from hournull.cli import main


@pytest.fixture(scope="session")
def bots(tmp_path_factory):
    """Import the BOTS logs once and return the folder of the store."""
    cache = os.getenv("HOURNULL_TEST_DATA")
    if not cache:
        pytest.skip("Set HOURNULL_TEST_DATA to the log cache directory.")
    folder = tmp_path_factory.mktemp("bots")
    root = folder / "store"
    config = folder / "hournull.toml"
    config.write_text(f"[store]\npath = '{root.as_posix()}'\n")
    context = Path(__file__).resolve().parents[3] / "src/hournull/data/context/botsv1.yaml"
    assert (
        main(
            [
                "ingest",
                "--config",
                str(config),
                "--dataset",
                "botsv1",
                "--context",
                str(context),
                str(Path(cache) / "botsv1"),
            ]
        )
        == 0
    )
    return root
