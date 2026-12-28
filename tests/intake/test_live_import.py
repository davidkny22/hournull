# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read continuously through a real import in a separate process."""

import os
import subprocess
import sys
from pathlib import Path
from time import perf_counter

from hournull.server import open_server
from hournull.store.contract import TypedQuery


def test_ingest_during_search(logs, monkeypatch):
    if getattr(os, "getuid", lambda: None)() == 0:
        monkeypatch.setattr(os, "getuid", lambda: 1)
    config = Path("hournull.toml")
    config.write_text('[scopes.reader]\ndatasets=["web"]\nclasses=["*"]\n')
    cfg, reader = open_server(config)
    query = TypedQuery("search_events")
    scope = cfg.scopes["reader"]
    command = [sys.executable, "-m", "hournull", "ingest", "--dataset", "web", "logs"]
    source = logs / "events"
    source.write_text('{"at":"2020-01-01T00:00:00Z","msg":"first"}\n')
    subprocess.run(command, check=True, timeout=30)  # noqa: S603
    assert reader.run(query, scope).total_matched == 1
    (logs / "more").write_text('{"at":"2020-01-01T00:00:01Z","msg":"second"}\n')
    calls = 0
    with subprocess.Popen(command) as process:  # noqa: S603
        try:
            deadline = perf_counter() + 30
            while process.poll() is None:
                result = reader.run(query, scope)
                assert result.total_matched in (1, 2)
                assert perf_counter() < deadline
                calls += 1
            assert process.returncode == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    assert calls > 0
    rows = reader.run(query, scope).rows
    assert [row["event"]["message"] for row in rows] == ["first", "second"]
    print(f"Completed {calls} searches during import.")


def test_today_stays_in_parts(logs, monkeypatch):
    from datetime import UTC, datetime

    from hournull.cli import main
    from hournull.intake import watch

    now = datetime.now(UTC)
    monkeypatch.setattr(watch, "now", lambda: now)
    command = ["ingest", "--dataset", "web"]
    for name in ("one", "two"):
        path = logs / name
        path.write_text(f'{{"at":"{now.isoformat()}","msg":"{name}"}}')
        assert main([*command, str(path)]) == 0
    parts = list(Path("hournull-data").rglob("part-*.parquet"))
    assert len(parts) == 2
    assert main(command) == 0
    assert all(p.exists() for p in parts)
