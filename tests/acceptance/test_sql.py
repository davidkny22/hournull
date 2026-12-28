# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

# ruff: noqa: S608
"""Distinguish rejections at the parser from denials by the locked engine."""

import json
import socket

from tests.server.connections import HOST, run

from .agent import agent, call, config, publish, record, refused

DISABLED = "disabled by configuration"
READ_ONLY = "A read query is required."


def corpus(root, url):
    """Yield each query that must fail, with the engine errors that may stop it."""
    source = root / "outside.csv"
    source.write_text("label\noutside\n")
    csv = source.as_posix().replace("'", "''")
    output = (root / "output.csv").as_posix()
    part = next((root / "hournull-data" / "dataset=logs").rglob("*.parquet")).as_posix()
    for query in (
        f"SELECT * FROM read_csv('{csv}')",
        f"SELECT * FROM read_blob('{csv}')",
        f"SELECT * FROM read_text('{csv}')",
        f"SELECT * FROM '{csv}'",
        f"ATTACH '{root.as_posix()}/outside.db'",
        f"COPY events TO '{output}'",
        f"COPY events TO '{csv}'",
        f"SELECT 1; COPY events TO '{output}'",
        f"SELECT 1; /* hidden */ SELECT * FROM read_csv('{csv}')",
        f"""WITH "{csv}" AS (SELECT * FROM "{csv}") SELECT * FROM "{csv}" """,
        f"""SELECT * FROM (WITH "{csv}" AS (SELECT 1) SELECT 1) t, "{csv}" """,
        f'WITH "csv" AS (SELECT 1) SELECT * FROM "{csv.removesuffix(".csv")}"."csv"',
        "INSTALL httpfs",
    ):
        yield query, (DISABLED, READ_ONLY)
    yield f"SELECT read_blob('{csv}')", ()
    for option in ("PER_THREAD_OUTPUT true", "PARTITION_BY (a)"):
        yield (
            f"COPY (SELECT 1 a, 2 b) TO '{part}' (FORMAT PARQUET, {option}, OVERWRITE true)",
            (READ_ONLY,),
        )
    yield f"COPY events TO '{part}' (FORMAT CSV)", (READ_ONLY,)
    for query in ("LOAD httpfs", f"SELECT * FROM read_csv('{url}')"):
        yield query, ("disabled", "requires the extension httpfs", READ_ONLY)
    for setting in (
        "TimeZone='Europe/London'",
        "allowed_paths=[]",
        "temp_directory='elsewhere'",
        "memory_limit='1GB'",
        "max_temp_directory_size='1GB'",
        "enable_external_access=true",
        "autoinstall_known_extensions=true",
        "autoload_known_extensions=true",
        "lock_configuration=false",
    ):
        yield "SET " + setting, (READ_ONLY,)
    for query in (
        "PRAGMA version",
        "PIVOT events ON dataset USING count(*)",
        "SELECT 1; SELECT 2",
        "SELECT * FROM (SELECT * FROM hidden)",
        "WITH RECURSIVE a AS (SELECT 1) SELECT * FROM a",
        "SELECT $$;$$; SELECT 2",
        "SELECT 1 /* /* */ */; SELECT 2",
        r"SELECT E'\n'; SELECT 2",
    ):
        yield query, ()


def test_sql(tmp_path):
    path = config(tmp_path)
    publish(tmp_path, record(1, "visible"))
    publish(tmp_path, record(2, "private"), dataset="hidden")

    async def exercise(queries):
        async with agent(path, "sql", zone="Asia/Tokyo") as c:
            for query, _ in queries:
                await refused(c, query)
            result = await call(
                c,
                "sql",
                query=(
                    "SELECT hz_event_id FROM events WHERE dataset IN "
                    "(SELECT dataset FROM events WHERE dataset IN ('logs','hidden'))"
                ),
            )
            assert result["rows"] == [{"hz_event_id": str(record(1, "").hz_event_id)}]
            utc = await call(
                c, "sql", query="SELECT strftime(to_timestamp(1470865507), '%H:%M') AS t"
            )
            assert utc["rows"][0]["t"]["$untrusted"]["value"] == "21:45"
        async with agent(path, "sql", bypass=True, zone="Asia/Tokyo") as c:
            for query, reasons in queries:
                if reasons:
                    await denied(c, path, query, reasons)
            assert (await call(c, "sql", query="SELECT count(*) AS n FROM events"))["rows"] == [
                {"n": 1}
            ]

    with socket.socket() as listener:
        listener.bind((HOST, 0))
        listener.listen()
        url = f"http://{HOST}:{listener.getsockname()[1]}/outside.csv"
        run(exercise(list(corpus(tmp_path, url))))
    assert (tmp_path / "outside.csv").read_text() == "label\noutside\n"
    assert not (tmp_path / "output.csv").exists()
    assert not (tmp_path / "outside.db").exists()


async def denied(c, path, query, reasons=(DISABLED,)):
    """Check that the database engine itself refused the query."""
    body = await call(c, "sql", query=query)
    assert body.get("code") == "error" and "kind" in body, (query, body)
    statement, error = json.loads(path.with_suffix(".errors").read_text())
    assert statement == query and any(reason in error for reason in reasons), (query, error)
