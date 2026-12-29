# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Provide a store, its settings and sample events to the server tests."""

import os
from datetime import UTC, datetime
from uuid import uuid4

import pytest

from hournull.ocsf import get_class
from hournull.store import DuckDBBackend
from hournull.store.contract import StoredEvent, TypedQuery

SEARCH = TypedQuery("search_events")
TWO_SCOPES = """
[scopes.reader]
datasets = ["logs"]
classes = ["*"]
[scopes.other]
datasets = ["private"]
classes = ["*"]
"""


def sample(cls="dns_activity"):
    """Return a minimal event of a class at the current time."""
    return StoredEvent(
        {"class_uid": get_class(cls).uid, "activity_id": 0}, datetime.now(UTC), (), uuid4()
    )


def publish(store, dataset="logs", cls="dns_activity"):
    """Store one sample event and return its file."""
    receipt = store.stage(dataset, [sample(cls)])
    store.publish(receipt.staged)
    return store.root / receipt.staged[0].removesuffix(".tmp")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """Return a settings file with one scope that may read everything, and an empty store."""
    if getattr(os, "getuid", lambda: None)() == 0:
        monkeypatch.setattr(os, "getuid", lambda: 1)
    config = tmp_path / "hournull.toml"
    config.write_text('[scopes.reader]\ndatasets=["*"]\nclasses=["*"]\nsql=true\n')
    return config, DuckDBBackend(tmp_path / "hournull-data")
