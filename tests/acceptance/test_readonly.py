# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the public handle and the agent's write boundary."""

from hournull.store import DuckDBBackend
from hournull.store.contract import BuiltinReadHandle
from tests.server.connections import run

from .agent import agent, call, config, publish, record, refused


def test_readonly(tmp_path):
    path = config(tmp_path)
    publish(tmp_path, record(1, "present"))
    root = tmp_path / "hournull-data"
    handle = DuckDBBackend(root).open_readonly()

    def public_calls(obj):
        return {
            name for name in dir(obj) if not name.startswith("_") and callable(getattr(obj, name))
        }

    assert public_calls(handle) == public_calls(BuiltinReadHandle) | {"start"}

    def contents():
        return {p: p.read_bytes() for p in root.rglob("*") if p.is_file()}

    before = contents()
    target = tmp_path / "export.csv"
    db = tmp_path / "new.db"

    async def exercise():
        async with agent(path, "readonly") as c:
            for query in (
                f"COPY events TO '{target.as_posix()}'",
                f"ATTACH '{db.as_posix()}'",
                "CREATE TABLE other AS SELECT * FROM events",
                "INSERT INTO events SELECT * FROM events",
            ):
                await refused(c, query)
            assert (await call(c, "sql", query="SELECT count(*) AS n FROM events"))["rows"] == [
                {"n": 1}
            ]

    run(exercise())
    assert contents() == before
    assert not target.exists() and not db.exists()
