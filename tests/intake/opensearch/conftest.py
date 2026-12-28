# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Supply a verified endpoint and a fixed poll clock."""

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Thread

import pytest

from hournull.intake import watch

from .server import Server


def configure(url, ca, **settings):
    """Write the address, certificate and settings for source siem to hournull.toml."""
    fields = {"url": url, "ca_cert": ca, "index": "logs-*", "dataset": "siem", **settings}
    Path("hournull.toml").write_text(
        "[sources.siem]\n" + "".join(f"{k}={json.dumps(v)}\n" for k, v in fields.items()),
        encoding="ascii",
    )


@pytest.fixture
def cluster(logs, monkeypatch):
    """Run a simulated OpenSearch server as the source siem, and take the time from its now."""
    with Server() as server:
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            server.now = datetime.now(UTC).replace(second=0, microsecond=0)
            server.start = server.now - timedelta(minutes=2)
            server.ms = int(server.start.timestamp()) * 1000
            monkeypatch.setattr(watch, "now", lambda: server.now)
            monkeypatch.setenv("HOURNULL_OS_USER", "reader")
            monkeypatch.setenv("HOURNULL_OS_PASSWORD", "private-test-login")
            configure(server.url, "ca.pem")
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


@pytest.fixture
def endpoint(cluster, monkeypatch):
    """Return the cluster, but read from a real server when HOURNULL_TEST_OS_URL is set."""
    if "HOURNULL_TEST_OS_URL" in os.environ:
        configure(
            os.environ["HOURNULL_TEST_OS_URL"],
            os.environ["HOURNULL_TEST_OS_CA"],
            index=os.environ["HOURNULL_TEST_OS_INDEX"],
        )
        for key in ("USER", "PASSWORD"):
            monkeypatch.setenv("HOURNULL_OS_" + key, os.environ["HOURNULL_TEST_OS_" + key])
    return cluster
