# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Recheck only the serving scope's files, including fixed snapshots."""

import json
import os
import stat

import pytest

from hournull.server import open_server
from hournull.store import DuckDBBackend
from hournull.store.contract import ContextRecord, ValidatedSQL

from .test_store import SEARCH, event, put


@pytest.mark.parametrize("fixed", [False, True])
@pytest.mark.parametrize("context", [False, True])
def test_mode_change(tmp_path, monkeypatch, fixed, context):
    if getattr(os, "getuid", lambda: None)() == 0:
        monkeypatch.setattr(os, "getuid", lambda: 1)
    config = tmp_path / "hournull.toml"
    config.write_text('[scopes.web]\ndatasets=["logs"]\nclasses=["*"]\nsql=true')
    backend = DuckDBBackend(tmp_path / "hournull-data")
    part = put(backend, event())
    backend.replace_context("logs", [ContextRecord("asset", host="web")])
    hidden = put(backend, event(1), dataset="other")
    target = next(backend.root.rglob("context-*.parquet")) if context else part
    snapshot = None
    if fixed:
        snapshot = tmp_path / "snapshot"
        snapshot.write_text(
            json.dumps(
                [p.relative_to(backend.root).as_posix() for p in backend.root.rglob("*.parquet")]
            )
        )
    cfg, reader = open_server(config, snapshot=snapshot)
    scope = cfg.scopes["web"]
    hidden.chmod(stat.S_IWRITE | stat.S_IREAD)
    assert reader.run(SEARCH, scope).total_matched == 1
    target.chmod(stat.S_IWRITE | stat.S_IREAD)
    with pytest.raises(PermissionError):
        reader.run(SEARCH, scope)
    with pytest.raises(PermissionError):
        reader.run_sql(ValidatedSQL("SELECT * FROM context"), scope)
    target.chmod(stat.S_IREAD)
    assert reader.run(SEARCH, scope).total_matched == 1
