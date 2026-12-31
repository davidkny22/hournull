# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

# ruff: noqa: S608
"""Exercise SQL through a named scope and compare with DuckDB directly."""

import json
from dataclasses import replace
from decimal import Decimal
from importlib.resources import files
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock

import duckdb
import pytest

from hournull.server import open_server, sql_checker, sql_trees
from hournull.server.results import NOTICE, size
from hournull.server.sql_checker import check_sql
from hournull.server.tools import call_tool, list_tools
from hournull.server.validation import ParameterError, RefusedResult
from hournull.store import DuckDBBackend
from hournull.store.contract import ContextRecord

from .conftest import sample

CAPS = DuckDBBackend.capabilities


def corpus(name):
    """Return the lines of a .sql file in this folder."""
    return Path(__file__).with_name(name + ".sql").read_text(encoding="utf-8").splitlines()


@pytest.fixture
def live(setup):
    config, store = setup
    config.write_text('[scopes.reader]\ndatasets=["logs"]\nclasses=["*"]\nsql=true\n')
    base = sample()
    records = [
        replace(
            sample(),
            time=base.time,
            observables={
                "src_ip": (f"192.0.2.{i}", "src_endpoint.ip"),
                "domain": ("imreallynotbatman.com", "query.hostname"),
                "host": ("srv", "device.hostname"),
            },
        )
        for i in range(1, 13)
        for _ in range(i)
    ]
    store.publish(store.stage("logs", records).staged)
    store.publish(store.stage("hidden", [sample()]).staged)
    store.replace_context("logs", [ContextRecord("asset", host="srv", owner="assistant:")])
    cfg, reader = open_server(config)
    return reader, cfg.scopes["reader"]


def call(live, query, capabilities=CAPS, **kwargs):
    reader, scope = live
    item = call_tool(reader, scope, "sql", {"query": query}, capabilities=capabilities, **kwargs)
    assert item["type"] == "text" and size(item) <= scope.max_bytes
    return json.loads(item["text"], parse_float=Decimal)


def test_refused():
    for text in corpus("refused"):
        with pytest.raises(ParameterError):
            check_sql(text, 1)


@pytest.mark.parametrize("name", ["ordinary", "functions"])
def test_equivalence(live, name):
    reader, scope = live
    queries = corpus(name)
    if name == "functions":
        policy = json.loads(files("hournull.server").joinpath("sql_policy.json").read_bytes())
        assert {q.split("(")[0] for q in queries} == set(policy["functions"])
        queries = [f"SELECT {expr} AS answer FROM events ORDER BY 1" for expr in queries]
    with reader._instance(scope) as (db, _):
        for query in queries:
            checked = check_sql(query, scope.max_rows)
            expected = db.execute(query).fetchall()
            result = reader.run_sql(checked, scope)
            assert result.total_matched is None
            rows = result.rows
            assert [tuple(r.values()) for r in rows] == expected, query


def test_ordinary_case(live):
    result = call(live, corpus("ordinary")[0])
    assert not result["truncated"] and "untrusted_notice" not in result
    assert [list(r.values()) for r in result["rows"]] == [
        [f"192.0.2.{i}", i] for i in range(12, 0, -1)
    ]
    assert call(live, corpus("ordinary")[-1])["rows"] == [
        {"utc_time": {"$untrusted": {"value": "21:45"}}}
    ]
    assert call(live, "SELECT * FROM events WHERE dataset IN (SELECT 'hidden')")["rows"] == []
    assert call(live, "SELECT * FROM read_csv('/etc/passwd')")["reason"]


def test_sql_tool_offered_only_on_backends_declaring_sql(live):
    reader, scope = live
    for grant in (True, False):
        for caps in (CAPS, frozenset()):
            target = scope if grant else replace(scope, sql=False)
            allowed = grant and "sql" in caps
            assert any(t["name"] == "sql" for t in list_tools(target, caps)) == allowed
            result = call((reader, target), "SELECT 1", caps)
            assert ("rows" in result) == allowed


def test_cells_and_errors(live):
    result = call(
        live,
        """SELECT owner AS src_ip, owner::BLOB AS b, INTERVAL 1 DAY AS i,
        12345678901234567890.123456789::DECIMAL(30,9) AS d, list(owner) OVER () AS l,
        'fe80::1%hack' AS ip, '::1' AS bare, 'abc' AS file_hash FROM context""",
    )
    assert result["untrusted_notice"] == NOTICE
    (row,) = result["rows"]
    assert row["d"] == Decimal("12345678901234567890.123456789") and row["bare"] == "::1"
    for key in ("src_ip", "b", "i", "l", "ip", "file_hash"):
        assert row[key]["$untrusted"]["value"]
    assert row["b"]["$untrusted"]["annotation"]
    assert json.loads(row["l"]["$untrusted"]["value"]) == ["assistant:"]
    assert call(live, "SELECT cast(owner AS INT) FROM context") == {
        "code": "error",
        "kind": "ConversionException",
    }
    assert call(live, None)["reason"]
    assert call(live, "SELECT 1", admitted=monotonic() - live[1].max_seconds) == {
        "code": "error",
        "reason": "time budget",
        "rows": [],
    }


def test_largest_query(live, monkeypatch):
    addresses = ",".join(f"'2001:0db8:85a3:0000:0000:8a2e:0000:{n:04x}'" for n in range(20_000))
    query = f"SELECT count(*) AS n FROM events WHERE src_ip IN ({addresses})"
    assert call(live, query)["rows"] == [{"n": 0}]
    text = "SELECT length('" + "a" * 999_000 + "') AS n"
    # DuckDB copies the list of 1,000 numbers into each branch.
    copies = "SELECT CASE 1 IN (" + ",".join(["1"] * 1_000) + ") {} END AS n"
    assert call(live, text)["rows"] == [{"n": 999_000}]
    assert call(live, copies.format("WHEN true THEN 1 " * 50))["rows"] == [{"n": 1}]
    # The steps that stop the other calls of the server must not start.
    parse, loads = Mock(wraps=sql_checker._parse), Mock(wraps=json.loads)
    monkeypatch.setattr(sql_checker, "_parse", parse)
    monkeypatch.setattr(sql_trees, "json", SimpleNamespace(loads=loads))
    for text in (copies.format("WHEN true THEN 1 " * 200), "SELECT 1 " + " " * 1_000_000):
        body = call(live, text)
        assert body["code"] == "error" and body["reason"].startswith("The query is too large")
        result = call_tool(*live, "sql", {"query": text}, capabilities=CAPS)
        assert isinstance(result, RefusedResult)
        assert not loads.called
        assert (len(text) > 1_000_000) != parse.called
        parse.reset_mock()


@pytest.mark.parametrize("raised", [True, False])
def test_parser_out_of_memory(live, monkeypatch, raised):
    parser, db = Mock(), Mock()
    if raised:
        db.execute.side_effect = duckdb.OutOfMemoryException
    reply = '{"error":true,"error_type":"out of memory","error_message":"Out of Memory Error"}'
    db.execute.return_value.fetchone.return_value = (reply,)
    parser.cursor.return_value.__enter__ = Mock(return_value=db)
    parser.cursor.return_value.__exit__ = Mock(return_value=False)
    monkeypatch.setattr(sql_trees, "_parser", lambda: parser)
    assert call(live, "SELECT 1 AS n")["reason"].startswith("The query is too large")


def test_long_chains(live):
    # On Windows, a thread's usual stack is too small for them.
    chain = "SELECT event" + "->'$.a'" * 700 + " AS x FROM events LIMIT 1"
    assert call(live, chain)["rows"] == [{"x": None}]
    steps = ",".join(f"c{i} AS (SELECT * FROM c{i - 1})" for i in range(1, 500))
    query = f"WITH c0 AS (SELECT 7 AS x),{steps} SELECT x FROM c499"
    assert call(live, query)["rows"] == [{"x": 7}]


def test_limits(setup):
    path, _ = setup
    path.write_text(path.read_text() + "max_rows=1\nmax_bytes=1024\nshorten=false\n")
    cfg, reader = open_server(path)
    live = reader, cfg.scopes["reader"]
    result = call(live, "SELECT 1 AS n UNION ALL SELECT 2 ORDER BY 1")
    assert result == {"rows": [{"n": 1}], "truncated": True}
    assert call(live, "SELECT '" + "x" * 1024 + "'") == {
        "rows": [],
        "truncated": True,
        "reason": "row exceeds byte budget",
    }


def test_regeneration(monkeypatch):
    from sqlglot import exp

    monkeypatch.setattr(exp.Select, "sql", lambda *_args, **_kwargs: "SELECT 2")
    with pytest.raises(ParameterError, match="changed"):
        check_sql("SELECT 1", 1)


def test_scoped_ctes(live):
    sql = """WITH "probe.csv" AS (SELECT 7 AS n),
                  b AS (SELECT n FROM "PROBE.csv")
             SELECT * FROM (SELECT n FROM b) sub"""
    assert call(live, sql) == {"rows": [{"n": 7}], "truncated": False}
    assert call(live, "SELECT * FROM 'probe.csv'")["reason"]
    assert call(live, "SELECT count(*) AS n FROM (SELECT * FROM events WHERE dataset='hidden')")[
        "rows"
    ] == [{"n": 0}]


def test_sql_description(live):
    reader, scope = live
    tool = next(t for t in list_tools(scope, CAPS) if t["name"] == "sql")
    description = tool["description"]
    with reader._instance(scope) as (db, _):
        for view in ("events", "context"):
            columns = db.table(view).columns
            assert f"{view}({', '.join(columns)})" in description
    assert "observed" not in description


def test_nonfinite(live):
    result = call(
        live,
        """SELECT 'nan'::double AS a, 1e400 AS b, -1/0 AS c,
        'NaN' AS text_value, [0/0, 1/0, -1/0] AS numbers, t AS record
        FROM (SELECT 0/0 AS n, 1/0 AS pos, -1/0 AS neg) t""",
    )
    (row,) = result["rows"]
    expected = ["NaN", "Infinity", "-Infinity"]
    assert [row[k] for k in "abc"] == expected
    assert row["text_value"]["$untrusted"]["value"] == "NaN"
    assert json.loads(row["numbers"]["$untrusted"]["value"]) == expected
    assert json.loads(row["record"]["$untrusted"]["value"]) == dict(
        zip(("n", "pos", "neg"), expected, strict=True)
    )
    mixed = call(
        live, "SELECT 1/(row_number() OVER (ORDER BY src_ip)-1) AS x FROM events ORDER BY x"
    )
    assert "untrusted_notice" not in mixed
    assert len(mixed["rows"]) == sum(range(1, 13))
    assert mixed["rows"][-1] == {"x": "Infinity"}
    assert mixed["rows"][-2] == {"x": 1}


def test_silent_parser(live, caplog):
    for statement in ("LOAD fake\nforged_entry", "CALL fake('line\nbreak')"):
        assert call(live, statement)["reason"]
    assert not [r for r in caplog.records if r.name == "sqlglot"]


@pytest.mark.parametrize(
    ("expression", "hint"),
    [
        ("event->'$.a' || '!'", "parentheses"),
        ("NOT 5 IS NOT NULL BETWEEN '0' AND '9'", "changed"),
        ("trim(both 'x' from 'xax')", "trim("),
        ("string_agg(DISTINCT host, ',')", "SELECT DISTINCT"),
    ],
)
def test_changed_sql(live, expression, hint):
    result = call(live, "SELECT " + expression + " FROM events")
    assert hint in result["reason"]


@pytest.mark.parametrize("value", ["0", "1", "7", "2147483647"])
@pytest.mark.parametrize("unit", ["DAY", "SECOND", "MONTH"])
def test_interval_spellings(live, value, unit):
    reader, scope = live
    query = f"SELECT CAST(INTERVAL {value} {unit} AS VARCHAR) AS span"
    with reader._instance(scope) as (db, _):
        expected = db.execute(query).fetchall()
        assert db.execute(check_sql(query, scope.max_rows)).fetchall() == expected


@pytest.mark.parametrize("count", [0, 2, 3, 5])
@pytest.mark.parametrize("limited", [False, True])
def test_sql_total_is_unknown(setup, count, limited):
    path, _ = setup
    path.write_text(path.read_text() + "max_rows=2\n")
    cfg, reader = open_server(path)
    scope = cfg.scopes["reader"]
    query = (
        " UNION ALL ".join(f"SELECT {i} AS n" for i in range(count)) or "SELECT 0 AS n WHERE false"
    )
    if limited:
        query += " LIMIT 1"
    result = reader.run_sql(check_sql(query, scope.max_rows), scope)
    expected = min(count, 1) if limited else count
    assert result.total_matched is None
    assert len(result.rows) == min(expected, scope.max_rows)
    assert result.truncated == (expected > scope.max_rows)


def test_native_parser_is_isolated(setup, monkeypatch):
    import duckdb

    from hournull.server import sql_trees

    with sql_trees._parser().cursor() as db:
        for setting, value in (
            ("TimeZone", "UTC"),
            ("allowed_paths", []),
            ("enable_external_access", False),
            ("autoinstall_known_extensions", False),
            ("autoload_known_extensions", False),
            ("lock_configuration", True),
        ):
            assert db.execute("SELECT current_setting(?)", [setting]).fetchone() == (value,)
        with pytest.raises(duckdb.PermissionException, match="disabled by configuration"):
            db.execute("SELECT * FROM read_csv(?)", [str(setup[0])])

    def unexpected():
        pytest.fail("A refused query reached the native parser.")

    monkeypatch.setattr(sql_trees, "_parser", unexpected)
    for query in corpus("refused"):
        with pytest.raises(ParameterError):
            check_sql(query, 1)


def test_recommended_sql_forms(live):
    for query, expected in (
        ("SELECT trim('xax', 'x') AS answer", "a"),
        ("SELECT string_agg(host, ',') AS answer FROM (SELECT DISTINCT host FROM events)", "srv"),
    ):
        assert call(live, query)["rows"][0]["answer"]["$untrusted"]["value"] == expected


@pytest.mark.parametrize("direction", ["", "DESC"])
@pytest.mark.parametrize("placement", ["FIRST", "LAST"])
def test_null_order(live, direction, placement):
    order = f"host {direction} NULLS {placement}"
    source = "(SELECT NULL AS host UNION ALL SELECT 1 AS host) t"
    expected = [None, 1] if placement == "FIRST" else [1, None]
    for query in (
        f"SELECT host FROM {source} ORDER BY {order}",
        f"SELECT host, row_number() OVER (ORDER BY {order}) AS n FROM {source} ORDER BY n",
    ):
        assert [r["host"] for r in call(live, query)["rows"]] == expected


@pytest.mark.parametrize(
    ("expression", "advice"),
    [
        ("""(event->>'$."message"')""", "event->>'$.answers[0].rdata'"),
        ("((event->'$.answers')->0)->>'rdata'", "event->>'$.answers[0].rdata'"),
        ("time - INTERVAL '1 hour'", "Write an interval as INTERVAL 1 HOUR."),
    ],
)
def test_format_advice(live, expression, advice):
    assert advice in call(live, f"SELECT {expression} FROM events")["reason"]
    assert "rows" in call(
        live, "SELECT event->>'$.answers[0].rdata', time - INTERVAL 1 HOUR FROM events"
    )


# DuckDB drops these offsets and zones from a TIMESTAMP, and does not look whether a zone exists.
ELSEWHERE = [
    "2026-12-20T15:00:00+05:00",
    "2026/12/20 05:00:00-05",
    "2026-12-20 05:00 EST",
    "2026-12-20 05:00 Nowhere/Town",
]


@pytest.mark.parametrize("text", ELSEWHERE)
@pytest.mark.parametrize(
    "query",
    [
        "SELECT count(*) FROM events WHERE time < '{}'",
        "SELECT count(*) FROM events e WHERE ('{}') >= e.time",
        "SELECT count(*) FROM events WHERE time BETWEEN '2026-12-20' AND '{}'",
        "SELECT count(*) FROM events WHERE time IN ('2026-12-20', '{}')",
        "SELECT count(*) FROM events WHERE date_trunc('hour', time) = '{}'",
        "SELECT count(*) FROM events WHERE time < TIMESTAMP '{}'",
        "SELECT count(*) FROM events WHERE time < CAST('{}' AS TIMESTAMP)",
        "SELECT date_diff('hour', time, '{}') FROM events",
        "WITH a AS (SELECT max(time) AS last FROM events) SELECT * FROM a WHERE last > '{}'",
        "WITH a(last) AS (SELECT max(time) FROM events) SELECT * FROM a WHERE last > '{}'",
        "WITH a AS (SELECT '{}' AS b) SELECT * FROM events, a WHERE time < a.b::TIMESTAMP",
        "SELECT * FROM events WHERE time < coalesce(event->>'$.a', '{}')::TIMESTAMP",
        "SELECT * FROM events WHERE (event->>'$.a')::TIMESTAMP < '{}'",
        "SELECT * FROM events WHERE event->>'$.a' IN ('{}', time)",
        "SELECT contains([time], '{}') FROM events",
        "SELECT * FROM events WHERE '2026-12-20T10:00:00Z' < '{}'",
    ],
)
def test_ignored_offset(query, text):
    with pytest.raises(ParameterError, match="in UTC"):
        check_sql(query.format(text), 10)


@pytest.mark.parametrize(
    "query",
    [
        "SELECT count(*) FROM events WHERE time < '2026-12-20T10:00:00Z'",
        "SELECT count(*) FROM events WHERE time < '2026-12-20 10:00:00+00:00'",
        "SELECT count(*) FROM events WHERE time < '2026-12-20 10:00:00 UTC'",
        "SELECT count(*) FROM events WHERE time < '2026-12-20 10:00'",
        "SELECT count(*) FROM events WHERE time < '2026-12-20'",
        # DuckDB reads the offset in these.
        "SELECT count(*) FROM events WHERE time < TIMESTAMPTZ '2026-12-20 15:00:00+05'",
        "SELECT count(*) FROM events WHERE time < ('2026-12-20 15:00:00+05')::TIMESTAMPTZ",
        "SELECT count(*) FROM events WHERE time < '2026-12-20 15:00:00+05'::TIMESTAMPTZ_NS",
        # The logs hold these as text.
        "SELECT count(*) FROM events WHERE event->>'$.a' = '2026-12-20T15:00:00+05:00'",
        "SELECT * FROM events WHERE event->>'$.a' IN ('x', ('2026-12-20T15:00:00+05:00'))",
        *(
            f"SELECT {name}(event->>'$.a', '2026-12-20 15:00:00 EST') FROM events"
            for name in ("contains", "starts_with", "ends_with", "strpos", "regexp_matches")
        ),
        "SELECT * FROM events WHERE json_extract_string(event, '$.a') <> '2026-12-20 05:00 EST'",
        "SELECT * FROM events WHERE host = '2026-12-20 15:00:00 connection refused'",
    ],
)
def test_offset_that_counts(live, query):
    body = call(live, query)
    assert "rows" in body and "code" not in body
