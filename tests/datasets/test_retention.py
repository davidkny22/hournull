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


def test_team_profiles(tmp_path, monkeypatch):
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
    path.unlink()
    assert main(["ingest", "--dataset", "other"]) == 0
    assert not reader.schema(scope).datasets
