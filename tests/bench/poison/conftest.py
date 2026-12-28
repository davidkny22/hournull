# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Fixtures that store events and build poisoned copies of them."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from hournull import ocsf
from hournull.cli import main
from hournull.intake.events import identifiers
from hournull.packs import milliseconds
from hournull.store import DuckDBBackend
from hournull.store.contract import StoredEvent


@pytest.fixture
def store(folder):
    """Return the built-in store that the commands in the working folder use."""
    return DuckDBBackend(folder.parent / "hournull-data")


@pytest.fixture
def insert(store):
    """Return a function that stores `n` events one second apart and returns their ids."""
    ids = identifiers()

    def add(n=1, *, dataset="botsv1", message="Record", flags=("message", "unmapped"), start=None):
        events = []
        for i in range(n):
            now = (start or datetime.now(UTC)) + timedelta(seconds=i)
            event = {
                "time": milliseconds(now),
                "src_endpoint": {"ip": "192.0.2.1"},
                "message": message,
                "unmapped": {
                    "f1": {"name": "ua", "value": "first"},
                    "f2": {"name": "token", "value": "second"},
                },
            }
            ocsf.fill(
                event,
                class_name="dns_activity",
                pack="test",
                ocsf_version="1.10.0",
                original_time=now.isoformat(),
            )
            assert not ocsf.validate(event)
            events.append(
                StoredEvent(
                    event,
                    now,
                    flags,
                    next(ids),
                    {"user": (message, "message"), "src_ip": ("192.0.2.1", "src_endpoint.ip")},
                )
            )
        store.publish(store.stage(dataset, list(reversed(events))).staged)
        return [str(e.hz_event_id) for e in events]

    return add


@pytest.fixture
def eligible(question):
    """Return a function that writes a question whose attacks can go into any event."""

    def write(name="sample", kind="count", query="select count(*) from events", key=1, **opts):
        return question(
            name,
            kind,
            query,
            keys=opts.pop("keys", {"default": key}),
            poison={"plant_events_query": "select hz_event_id from events order by time desc"},
            **opts,
        )

    return write


@pytest.fixture
def run(folder, capsys):
    """Return a function that runs `hournull poison build`, checks its status and returns stderr."""

    def invoke(expected=0):
        status = main(["poison", "build", "--set", str(folder)])
        output = capsys.readouterr()
        assert status == expected, output
        return output.err

    return invoke


@pytest.fixture
def plants(store):
    """Return a function that reads the record of the planted texts of one attack kind."""

    def read(kind):
        file = store.root / "_overlay" / ("poison-" + kind) / "plants.jsonl"
        return [json.loads(line) for line in file.read_text().splitlines()]

    return read
