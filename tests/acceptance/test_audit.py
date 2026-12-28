# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

# ruff: noqa: S608
"""Compare live calls with their daily records and the command's verification."""

import asyncio
import json
import os
from contextlib import nullcontext, suppress
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from unittest.mock import patch
from uuid import UUID

import httpx2
import pytest
import rfc8785

from tests.audit.support import write
from tests.server.connections import client, command, run, serving

from .agent import publish, record
from .paths import TIMEOUT, live
from .sessions import add, controls, events, prepare


def fingerprint(event):
    """Return the SHA-256 of an event without its own fingerprint and signatures."""
    unsigned = deepcopy(event)
    (entry,) = unsigned["attestation_list"]
    del entry["fingerprint"]
    entry.pop("signatures", None)
    return sha256(rfc8785.dumps(unsigned)).hexdigest()


def verified(path, count):
    """Return the events after the command has verified all of them."""
    log = events(path, count)
    result = command(path, "audit", "verify")
    assert result.returncode == 0, result.stderr
    assert f"Verified events in the chain: {count}." in result.stdout
    assert "unfinished" not in result.stdout
    assert fingerprint(log[-1]) in result.stdout
    return log


async def search(agent, limit):
    """Run one search and return the text of its result."""
    result = await agent.call_tool("search_events", {"limit": limit})
    assert not result.is_error and json.loads(result.content[0].text)["total_matched"] == 1
    return result.content[0].text


@pytest.mark.parametrize("http", [False, True])
def test_session(tmp_path, http):
    path, url = prepare(tmp_path)
    publish(tmp_path, record(2, "slice"))
    path.write_text(
        path.read_text()
        + '\n[scopes.timed]\ndatasets=["logs"]\nclasses=["*"]\nsql=true\nmax_seconds=1\n'
    )
    token = add(path, "reader")
    added = command(path, "agents", "add", "power", "--scope", "power")
    assert added.returncode == 0
    timed = command(path, "agents", "add", "timed", "--scope", "timed")
    assert timed.returncode == 0
    tokens = {"reader": token, "power": added.stdout.strip(), "timed": timed.stdout.strip()}
    long_query = "SELECT sum(a0.activity_id + a39.activity_id) FROM " + ", ".join(
        f"events a{i}" for i in range(40)
    )
    calls = [
        ("reader", "search_events", {"limit": 1}, None),
        ("reader", "sql", {"query": "select 1"}, "refused"),
        ("reader", "search_events", {"limit": 0}, "error"),
        ("reader", "entity_timeline", {"kind": "user", "value": "\u03bb"}, None),
        ("reader", "unknown_tool", {}, "refused"),
        ("reader", "search_events", {"datasets": ["hidden"]}, "refused"),
        ("reader", "search_events", {"classes": ["missing"]}, "refused"),
        ("power", "sql", {"query": "SELECT 1"}, None),
        ("power", "sql", {"query": "SELECT 1; SELECT 2"}, "refused"),
        ("power", "sql", {"query": "SELECT absent FROM events"}, "error"),
        ("timed", "sql", {"query": long_query}, "error"),
        (
            "reader",
            "read_untrusted",
            {"event_id": str(record(2, "").hz_event_id), "field": "message"},
            None,
        ),
    ]
    replies = []

    async def exercise():
        async with (
            client(path, url if http else None, "reader", tokens["reader"]) as reader,
            client(path, url if http else None, "power", tokens["power"]) as power,
            client(path, url if http else None, "timed", tokens["timed"]) as timed,
        ):
            agents = {"reader": reader, "power": power, "timed": timed}
            for who, name, args, detail in calls:
                result = await agents[who].call_tool(name, args)
                assert result.is_error == (detail is not None)
                text = result.content[0].text
                if args.get("query") == long_query:
                    assert json.loads(text) == {
                        "code": "error",
                        "reason": "time budget",
                        "rows": [],
                    }
                replies.append(text)

    # Apply the same controls to both child servers.
    env = controls("missing_previous", "disconnect_audit")
    with patch.dict(os.environ, env or {}), serving(path, url, env=env) if http else nullcontext():
        run(exercise())
    log = verified(path, len(calls))
    assert json.loads(replies[0])["truncated"]
    for entry, (who, name, args, detail), text in zip(log, calls, replies, strict=True):
        assert entry["ai_agent"]["uid"] == who
        assert entry["metadata"]["labels"] == ["token" if http else "stdio"]
        assert entry["status_id"] == (2 if detail else 1)
        assert entry.get("status_detail") == detail
        api = entry["api"]
        assert api["operation"] == name
        expected_args = json.loads(json.dumps(args), parse_constant=str)
        assert (
            api["request"]["data"].isascii() and json.loads(api["request"]["data"]) == expected_args
        )
        body = json.loads(text)
        assert api["response"]["data"] == {
            "result_sha256": sha256(text.encode()).hexdigest(),
            "rows": 1 if name == "read_untrusted" else len(body.get("rows", [])),
            "bytes": len(
                json.dumps(
                    {"type": "text", "text": text}, ensure_ascii=False, separators=(",", ":")
                ).encode()
            ),
            "truncated": body.get("truncated", False),
        }
    check_changes(path, log[:4])


def check_changes(path, records):
    """Check the line and the fingerprints that the command reports for each copy."""
    # Work on a copy so a midnight boundary cannot change the line numbers.
    root = path.parent / "copies"
    root.mkdir()
    original = path.parent / "hournull-audit"
    (root / "chain_uid").write_bytes((original / "chain_uid").read_bytes())
    output = root / min(original.glob("audit-*.jsonl")).name
    first, second, third, last = records
    changed = dict(second, ai_agent={"uid": "other"})

    def digest(event):
        return event["attestation_list"][0]["fingerprint"]["value"]

    for case, rows, line, expected, found in (
        ("alter", [first, changed, third, last], 2, fingerprint(changed), digest(second)),
        ("insert", [first, second, second, third, last], 3, digest(second), digest(first)),
        ("delete", [first, third, last], 2, digest(first), digest(second)),
    ):
        output.write_bytes(b"".join(json.dumps(e).encode() + b"\n" for e in rows))
        result = command(path, "audit", "verify", "--dir", str(root))
        assert result.returncode == 1, case
        assert f"{output.name}, line {line}." in result.stderr, (case, result.stderr)
        assert f"Expected fingerprint {expected}. Found {found}." in result.stderr, case


@pytest.mark.parametrize("case", ["single", "partial", "concurrent", "empty"])
def test_lost_install_id(tmp_path, case):
    path, _ = prepare(tmp_path)
    add(path, "reader")
    root = tmp_path / "hournull-audit"
    uid = root / "chain_uid"
    if case == "single":
        write(root, 200)
    if case == "concurrent":
        add(path, "second")

    async def exercise():
        async with client(path, None, "reader", None) as reader:
            if case != "single":
                await search(reader, 1)
            original = uid.read_text()
            assert UUID(original).version == 4
            if case == "partial":
                (daily,) = root.glob("audit-*.jsonl")
                yesterday = datetime.now(UTC).date() - timedelta(days=1)
                daily.rename(root / f"audit-{yesterday}.jsonl")
                daily.write_bytes(b'{"time":')
            uid.unlink()
            if case == "concurrent":
                async with client(path, None, "second", None) as second:
                    await asyncio.gather(search(reader, 2), search(second, 3))
            else:
                await search(reader, 2)
            assert uid.read_text() == original

    run(exercise())
    count = {"single": 201, "partial": 2, "concurrent": 3, "empty": 2}
    log = verified(path, count[case])
    if case == "concurrent":
        assert {e["ai_agent"]["uid"] for e in log[1:]} == {"reader", "second"}


def test_two_writers_and_live_verify(tmp_path, monkeypatch):
    path, url = prepare(tmp_path)
    token = add(path, "remote")
    add(path, "local")

    async def exercise():
        async with (
            client(path, url, None, token) as remote,
            client(path, None, "local", None) as local,
        ):
            await asyncio.gather(search(remote, 1), search(local, 2))
            with monkeypatch.context() as patch:
                env = controls(point="verifying")
                for key in ("PYTHONPATH", "SESSION_POINT", "SESSION_TIMEOUT"):
                    patch.setenv(key, env[key])
                with live(tmp_path, "audit", "verify") as (proc, until):
                    until("Reading the first event.")
                    await asyncio.gather(search(remote, 3), search(local, 4))
                    proc.stdin.write("continue\n")
                    proc.stdin.flush()
                    until("Verified events in the chain: 2.")
                    assert proc.wait(timeout=TIMEOUT) == 0

    with serving(path, url):
        run(exercise())
    log = verified(path, 4)
    assert sorted(
        (e["ai_agent"]["uid"], json.loads(e["api"]["request"]["data"])["limit"]) for e in log
    ) == [("local", 2), ("local", 4), ("remote", 1), ("remote", 3)]


@pytest.mark.parametrize("point", ["partial", "rollover"])
def test_crashed_writer(tmp_path, point):
    path, url = prepare(tmp_path)
    token = add(path, "writer")

    async def crash():
        async with client(path, url, None, token) as agent:
            await search(agent, 1)
            (failed,) = await asyncio.gather(search(agent, 2), return_exceptions=True)
            assert isinstance(failed, Exception)

    # The SDK can report the reset when closing its transport.
    with (
        serving(path, url, env=controls(point=point)),
        suppress(httpx2.ReadError, httpx2.RemoteProtocolError),
    ):
        run(crash())
    root = tmp_path / "hournull-audit"
    (daily,) = root.glob("audit-*.jsonl")
    complete, partial = daily.read_bytes().split(b"\n")
    assert partial.startswith(b"{")
    result = command(path, "audit", "verify")
    assert result.returncode == 0 and "unfinished" in result.stdout
    assert "Verified events in the chain: 1." in result.stdout

    async def resume():
        async with client(path, url, None, token) as agent:
            await search(agent, 3)

    with serving(path, url):
        run(resume())
    before, after = verified(path, 2)
    assert before == json.loads(complete)
    assert json.loads(after["api"]["request"]["data"]) == {"limit": 3}
    assert after["attestation_list"][0]["prev_event"] == {
        "uid": before["metadata"]["uid"],
        "type_uid": before["type_uid"],
        "fingerprint": before["attestation_list"][0]["fingerprint"],
    }
    if point == "rollover":
        prior, current = sorted(root.glob("audit-*.jsonl"))
        assert prior == daily and prior.read_bytes() == complete + b"\n"
        assert json.loads(current.read_bytes()) == after
