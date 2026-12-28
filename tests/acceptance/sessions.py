# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Prepare a small store and isolate process controls from ordinary commands."""

import os
from pathlib import Path

from hournull import ocsf
from tests.server.connections import command, configure, records

from .paths import TIMEOUT, mutation
from .samples import VERSION, dns


def prepare(root, extra=""):
    """Write a configuration and import one event.

    Return the path of the configuration and the URL of the server.
    """
    path = root / "hournull.toml"
    url = configure(path, extra)
    source = root / "dns.jsonl"
    source.write_text(dns("only.example"))
    imported = command(path, "ingest", "--dataset", "logs", str(source))
    assert imported.returncode == 0, imported.stderr
    return path, url


def add(path, name, *options):
    """Add an agent with the scope reader and return its token."""
    result = command(path, "agents", "add", name, "--scope", "reader", *options)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def controls(*faults, point=""):
    """Return the environment for the chosen point, or None if there is none."""
    for fault in faults:
        if mutation(fault):
            point = fault
    if not point:
        return None
    hooks = Path(__file__).with_name("session_hooks")
    return dict(
        os.environ,
        PYTHONPATH=os.pathsep.join([str(hooks), os.getenv("PYTHONPATH", "")]),
        SESSION_POINT=point,
        SESSION_TIMEOUT=str(TIMEOUT),
    )


def events(path, expected):
    """Return the log after checking the number, the IDs and the format of its events."""
    log = records(path)
    assert len(log) == expected, "Each authenticated call must leave one event."
    assert len({e["metadata"]["uid"] for e in log}) == expected
    for event in log:
        assert event["metadata"]["version"] == VERSION
        assert event["type_uid"] == 600302  # API Activity, Read.
        assert not ocsf.validate(event), event
    return log
