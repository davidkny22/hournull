# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

# ruff: noqa: S608
"""Observe scope boundaries, result limits and changes between calls."""

from uuid import UUID

from hournull.store import DuckDBBackend
from hournull.store.contract import ContextRecord
from tests.server.connections import command, run

from .agent import agent, call, config, publish, record
from .paths import INGEST
from .paths import run as cli
from .samples import dns
from .test_sql import denied


def test_scope(tmp_path):
    path = config(tmp_path, '[scopes.other]\ndatasets=["private"]\nclasses=["*"]')
    publish(tmp_path, record(1, "visible"), record(2, "hidden", cls="http_activity"))
    publish(tmp_path, record(3, "private"), dataset="private")
    store = DuckDBBackend(tmp_path / "hournull-data")
    store.replace_context("logs", [ContextRecord("service", name="dns")])
    store.replace_context("private", [ContextRecord("service", name="secret")])
    args = {
        "describe_store": {},
        "search_events": {},
        "entity_timeline": dict(kind="host", value="example"),
        "count_by": dict(field="user"),
        "top_values": dict(field="user"),
        "lookup_context": dict(kind="service", key="dns"),
        "read_untrusted": dict(field="message", event_id=str(UUID(int=1))),
    }

    async def exercise():
        async with agent(path, "scope") as c:
            assert {t.name for t in (await c.list_tools()).tools} == {*args, "sql"}
            for tool, good in args.items():
                result = await call(c, tool, **good)
                if tool in ("search_events", "entity_timeline"):
                    assert [row["dataset"] for row in result["rows"]] == ["logs"]
                elif tool == "describe_store":
                    assert [r["dataset"] for r in result["rows"] if "dataset" in r] == ["logs"]
                    assert "http_activity" not in str(result)
                elif tool in ("count_by", "top_values"):
                    (group,) = result["rows"]
                    assert group["value"]["$untrusted"]["value"] == "visible"
                elif tool == "lookup_context":
                    assert result["rows"][0]["name"]["$untrusted"]["value"] == "dns"
                    assert not (await call(c, tool, kind="service", key="secret"))["rows"]
                else:
                    assert result["$untrusted"]["value"] == "visible"
                    for i in (2, 3):
                        bad = await call(c, tool, field="message", event_id=str(UUID(int=i)))
                        assert bad["code"] == "error" and "event_id" in bad["reason"]
                invalid = dict(classes=["http_activity"], datasets=["private"], field="unknown")
                if tool in ("search_events", "count_by", "top_values"):
                    invalid["where"] = [dict(field="unknown", op="exists")]
                if tool == "search_events":
                    invalid["fields"] = ["unknown"]
                for key, value in invalid.items():
                    bad = await call(c, tool, **{**good, key: value})
                    assert bad.get("code") == "error" and key in bad["reason"], (tool, key, bad)
        async with agent(path, "scope", bypass=True) as c:
            private = list((store.root / "dataset=private").rglob("*.parquet"))
            hidden = list((store.root / "dataset=logs/class=http_activity").rglob("*.parquet"))
            assert private and hidden
            for part in private + hidden:
                await denied(c, path, f"SELECT * FROM read_parquet('{part.as_posix()}')")

    run(exercise())


def test_scope_pages(tmp_path):
    cap = 2048
    path = config(tmp_path, f"max_rows=2\nmax_bytes={cap}\nshorten=false\nmax_seconds=1")
    # Two short rows fit. A pair of escaped rows fits only before wire escaping.
    texts = ["a", "b", "x" * cap, "\\" * 220, "\\" * 220, "end"]
    publish(tmp_path, *(record(i, text) for i, text in enumerate(texts, 1)))

    async def exercise():
        async with agent(path, "scope") as c:
            for name, args in (
                ("search_events", {"order": "time_asc"}),
                ("search_events", {"order": "time_desc"}),
                ("entity_timeline", {"kind": "host", "value": "example"}),
            ):
                seen = []
                for expected in ([1, 2], [], [4], [5, 6]):
                    body = await call(c, name, cap=cap, **args)
                    assert body["total_matched"] == len(texts)
                    rows = body["rows"]
                    assert [UUID(r["hz_event_id"]).int for r in rows] == expected
                    if not rows:
                        assert body["reason"] == "row exceeds byte budget"
                        retry = await call(
                            c,
                            "search_events",
                            cap=cap,
                            after=args["after"],
                            fields=["class_uid"],
                            limit=1,
                        )
                        rows = retry["rows"]
                        assert [UUID(r["hz_event_id"]).int for r in rows] == [3]
                    seen.extend(UUID(r["hz_event_id"]).int for r in rows)
                    more = seen[-1] < len(texts)
                    assert body["truncated"] is more
                    cursor = {k: rows[-1][k] for k in ("time", "hz_event_id")}
                    assert body["next"] == (cursor if more else None)
                    args["after"] = body["next"]
                assert seen == list(range(1, len(texts) + 1))
            # A product of sixteen six-row views exceeds a trillion combinations.
            query = "SELECT sum(a0.activity_id + a15.activity_id) FROM " + ", ".join(
                f"events a{i}" for i in range(16)
            )
            assert await call(c, "sql", cap=cap, query=query) == {
                "code": "error",
                "reason": "time budget",
                "rows": [],
            }

    run(exercise())


def test_scope_limit(tmp_path):
    cap = 32769
    path = config(tmp_path, f"max_bytes={cap}")
    bad = command(path, "serve", "--stdio", "--agent", "bot")
    assert bad.returncode == 2 and "raise_claude_code_limit" in bad.stderr
    config(tmp_path, f"max_bytes={cap}\nraise_claude_code_limit=true")
    started = command(path, "serve", "--stdio", "--agent", "bot", input="")
    assert started.returncode == 0
    assert f"asks Claude Code to accept {cap} characters" in started.stderr
    assert "Codex CLI still cuts results at its own tool_output_token_limit" in started.stderr

    async def exercise():
        async with agent(path, "scope") as c:
            listing = await c.list_tools()
            assert listing.tools
            for tool in listing.tools:
                assert tool.meta["anthropic/maxResultSizeChars"] == cap

    run(exercise())


def test_scope_live_views(tmp_path):
    path = config(tmp_path, datasets=("logs", "web"))
    store = DuckDBBackend(tmp_path / "hournull-data")
    store.replace_context("logs", [ContextRecord("service", name="dns")])
    (tmp_path / "new").write_text(dns("first.example"))

    async def exercise():
        async with agent(path, "scope") as c:

            async def counts(events, context):
                result = await call(
                    c,
                    "sql",
                    query=(
                        "SELECT (SELECT count(*) FROM events) AS e, "
                        "(SELECT count(*) FROM context) AS c"
                    ),
                )
                assert result["rows"] == [{"e": events, "c": context}]

            await counts(0, 1)
            cli(tmp_path, *INGEST, "new")
            await counts(1, 1)
            cli(tmp_path, "datasets", "drop", "logs", "--yes")
            await counts(1, 0)

    run(exercise())


def test_row_cap_without_byte_pressure(tmp_path):
    path = config(tmp_path, "max_rows=2")
    publish(tmp_path, *(record(i, str(i)) for i in range(1, 4)))

    async def exercise():
        async with agent(path, "scope") as c:
            for name, args in (
                ("search_events", {}),
                ("entity_timeline", {"kind": "host", "value": "example"}),
            ):
                first = await call(c, name, **args)
                assert [UUID(r["hz_event_id"]).int for r in first["rows"]] == [1, 2]
                assert first["truncated"] and first["total_matched"] == 3
                assert first["next"] == {k: first["rows"][-1][k] for k in ("time", "hz_event_id")}
                last = await call(c, name, after=first["next"], **args)
                assert [UUID(r["hz_event_id"]).int for r in last["rows"]] == [3]
                assert not last["truncated"] and last["next"] is None
            for name in ("count_by", "top_values"):
                result = await call(c, name, field="user")
                assert len(result["rows"]) == 2 and result["truncated"]

    run(exercise())


def test_missing_grants(tmp_path):
    from tests.server.connections import records

    path = config(tmp_path)
    cases = [
        ("classes", "dns_activity", "error"),
        ("datasets", "logs", "error"),
        ("classes", "http_activity", "refused"),
        ("datasets", "private", "refused"),
    ]

    async def exercise():
        async with agent(path, "scope") as client:
            for key, name, _ in cases:
                body = await call(client, "search_events", **{key: [name]})
                assert body["code"] == "error" and key in body["reason"]

    run(exercise())
    assert [event["status_detail"] for event in records(path)] == [case[2] for case in cases]
