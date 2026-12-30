# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise retention with a team manifest that names multiple store datasets."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

import yaml

from hournull.cli import main
from hournull.config.schema import Scope
from hournull.store import DuckDBBackend
from hournull.store.contract import StoredEvent


def test_team_profiles(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    folder = tmp_path / "datasets"
    folder.mkdir()
    old = datetime.now(UTC) - timedelta(days=2)
    manifest = {
        "license": "Internal",
        "collected": old.year,
        "profiles": {"default": ["archive"], "extra": ["archive", "detail"]},
        "files": [
            dict(
                dataset=name,
                profile=profile,
                url=f"https://example.invalid/{name}",
                bytes=len(name),
                sha256=sha256(name.encode()).hexdigest(),
            )
            for name, profile in (("archive", "default"), ("detail", "extra"))
        ],
    }
    path = folder / "records.yaml"
    path.write_text(yaml.safe_dump(manifest))
    backend = DuckDBBackend(tmp_path / "hournull-data")
    reader = backend.open_readonly()
    scope = Scope(datasets=("*",), classes=("*",))
    for name in ("archive", "detail", "records"):
        event = StoredEvent({"class_uid": 4001, "activity_id": 1}, old, (), uuid4())
        backend.publish(backend.stage(name, [event]).staged)
    assert set(reader.schema(scope).datasets) == {"archive", "detail", "records"}
    (tmp_path / "hournull.toml").write_text("[store]\nretention_days=1")
    assert main(["ingest", "--dataset", "other"]) == 0
    assert set(reader.schema(scope).datasets) == {"archive", "detail"}
    # The share with the team's files is not connected: its folder is missing or empty.
    share, away = tmp_path / "share", tmp_path / "away"
    share.mkdir()
    folder.rename(share / "datasets")
    monkeypatch.setenv("HOURNULL_PATH", str(share))
    share.rename(away)
    log = tmp_path / "log.json"
    log.write_text("{}")
    for mounted in (False, True):
        if mounted:
            share.mkdir()
        # Without a log, ingest only cleans up the store.
        for paths, code in (([str(log)], 1), ([], 0)):
            assert main(["ingest", "--dataset", "other", *paths]) == code
            assert ascii(str(share)) in capsys.readouterr().err
    assert set(reader.schema(scope).datasets) == {"archive", "detail"}
    share.rmdir()
    away.rename(share)
    (share / "datasets" / path.name).unlink()
    assert main(["ingest", "--dataset", "other"]) == 0
    assert not reader.schema(scope).datasets
