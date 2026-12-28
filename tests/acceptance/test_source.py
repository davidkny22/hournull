# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare the source history with published events after command restarts."""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tests.intake.opensearch.conftest import configure

from .paths import TIMEOUT, environment, rows
from .samples import dns
from .source_cluster import PREFIX, WRITER, cluster, documents

TARGETS = ["standin"]
if all(os.getenv(PREFIX + key) for key in ("URL", *WRITER)):
    TARGETS.append("docker")


@pytest.fixture
def source(tmp_path, monkeypatch):
    """Return the environment, the time of the first record and a function that imports."""
    monkeypatch.chdir(tmp_path)
    env = environment(tmp_path, "")
    for key in WRITER:
        env.pop(PREFIX + key, None)
    env["PYTHONPATH"] = str(Path(__file__).with_name("command_hooks"))
    start = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=2)

    def ingest(*, closing=False, stop="", changed="", at=None, since=True):
        now = at or start + timedelta(minutes=2, hours=int(closing))
        result = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-m",
                "hournull",
                "ingest",
                "--source",
                "siem",
                *(["--since", start.isoformat()] if since else []),
            ],
            env=dict(env, POLL_AT=now.isoformat(), STOP_AT=stop),
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        if changed:
            assert result.returncode == 1 and f"changed {changed}." in result.stderr, result
        elif stop:
            assert result.returncode == 77, result
            assert f"{stop} {'closing' if closing else 'open'}" in result.stdout.splitlines()
        else:
            assert result.returncode == 0, result.stderr
        return result.stdout

    return env, start, ingest


def stored(root):
    """Return the hosts of all stored events in order."""
    return sorted(row["event"]["query"]["hostname"] for row in rows(root))


def restart(root, ingest, closing):
    """Interrupt the import before and after it writes its journal entry, then run it again."""
    log = root / "hournull-data" / "_ingested.jsonl"
    before = log.read_bytes()
    visible = stored(root)
    ingest(stop="before", closing=closing)
    assert log.read_bytes() == before and stored(root) == visible
    ingest(stop="after", closing=closing)
    after = log.read_bytes()
    assert after.startswith(before) and after.endswith(b"\n")
    record = json.loads(after[len(before) :])
    assert bool(record["finished"]) == closing
    assert stored(root) == visible
    ingest(closing=closing)


@pytest.mark.parametrize("target", TARGETS)
def test_source_history(tmp_path, source, target):
    env, start, ingest = source
    with (
        cluster(target == "docker", env) as (url, ca, index, server),
        documents(server, index) as (prefix, put, remove),
    ):
        configure(url, ca, index=index, catch_up_hours=1)
        expected = []

        def add(name, minute=0):
            uid = prefix + name
            stamp = (start + timedelta(minutes=minute)).isoformat()
            put(uid, {**json.loads(dns(uid, stamp)), "@timestamp": stamp})
            expected.append(uid)

        add("deleted")
        add("kept")
        put(prefix + "unknown", {"@timestamp": start.isoformat(), "unknown": True})
        put(prefix + "untimed", json.loads(dns("untimed", start.isoformat())))
        output = ingest()
        assert stored(tmp_path) == sorted(expected)
        assert "Records read 3, malformed 0, converted 2, unmatched 1" in output
        assert "Records without the time field '@timestamp': 1." in output
        journal = tmp_path / "hournull-data" / "_ingested.jsonl"
        assert (
            int((start + timedelta(minutes=1)).timestamp()) * 1000
            in json.loads(journal.read_bytes())["slices"]
        )

        add("late")
        add("empty", 1)
        restart(tmp_path, ingest, False)
        assert stored(tmp_path) == sorted(expected)
        remove(prefix + "deleted")
        add("replacement")
        assert "Records read 0," in ingest()
        restart(tmp_path, ingest, True)
        assert prefix + "replacement" in stored(tmp_path), "The equal-count replacement is missing."
        assert stored(tmp_path) == sorted(expected)
        put(prefix + "expired", {**json.loads(dns("expired")), "@timestamp": start.isoformat()})
        assert "Records read 0," in ingest(closing=True)
        assert stored(tmp_path) == sorted(expected)


@pytest.mark.parametrize("target", TARGETS)
def test_late_arrivals(tmp_path, source, target):
    env, start, ingest = source
    with (
        cluster(target == "docker", env) as (url, ca, index, server),
        documents(server, index) as (prefix, put, _),
    ):
        configure(url, ca, index=index, catch_up_hours=1)
        expected = []

        def add(name, when=start):
            uid = prefix + name
            stamp = when.isoformat()
            put(uid, {**json.loads(dns(uid, stamp)), "@timestamp": stamp})
            expected.append(uid)

        add("first")
        ingest()
        add("late-one")
        add("late-two")
        ingest(at=start + timedelta(minutes=59))
        assert stored(tmp_path) == sorted(expected)
        # Poll after the first second's hour but before the late record arrives.
        ingest(at=start + timedelta(hours=1, seconds=1))
        late = start + timedelta(seconds=50)
        add("inside", late)
        ingest(at=late + timedelta(hours=1) - timedelta(seconds=1))
        assert stored(tmp_path) == sorted(expected)
        add("while-stopped", start + timedelta(hours=3))
        ingest(at=start + timedelta(days=2), since=False)
        assert stored(tmp_path) == sorted(expected)


@pytest.mark.parametrize("setting", ["index", "time_field", "dataset"])
def test_source_change(source, setting):
    env, _, ingest = source
    with cluster(False, env) as (url, ca, index, server):
        configure(url, ca, index=index)
        ingest()
        before = list(server.calls)
        configure(url, ca, **{setting: "changed"})
        ingest(changed=setting)
        assert server.calls == before
