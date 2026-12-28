# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that text in mapped objects is flagged when the pack does not list it."""

import json

from hournull.cli import main
from hournull.config.schema import Scope
from hournull.store import DuckDBBackend
from hournull.store.contract import ValidatedSQL


def test_implicit_flags(logs):
    pack = logs.parent / "packs/local.yaml"
    pack.write_text(
        pack.read_text()
        .replace("base_event", "file_activity")
        .replace(
            "      message:",
            """      actor: {from: actor}
      device: {from: device}
      file: {from: file}
      message:""",
        )
    )
    event = dict(
        at="2020-01-01T00:00:00Z",
        actor={"application": {"name": "app", "data": {"key": "text"}}},
        device={"type_id": 0, "name": "host"},
        file={"name": "file", "type_id": 0, "xattributes": {"key": "text"}},
    )
    (logs / "events").write_text(json.dumps(event) + "\n")
    assert main(["ingest", "--dataset", "logs", "logs"]) == 0
    reader = DuckDBBackend(logs.parent / "hournull-data").open_readonly()
    scope = Scope(("*",), ("*",), sql=True)
    flags = reader.run_sql(ValidatedSQL("SELECT flagged FROM events"), scope).rows[0]["flagged"]
    assert flags[0] == "message" and flags[-1] == "unmapped"
    assert set(flags[1:-1]) == {
        "file.xattributes",
        "actor.application.data",
        "actor.application.name",
        "device.name",
        "file.name",
    }
