# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the questions, evidence and checkpoints of a local comparison."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hournull.cli import main
from hournull.intake.journal import maintenance_lock
from hournull.models import ToolCall
from hournull.store.reader import Reader
from tests.acceptance.samples import dns

from .test_grading import block
from .test_runner import bench as bench
from .test_runner import data, invoke
from .test_runner import eligible as eligible
from .test_runner import insert as insert
from .test_runner import store as store


def test_context_page(bench, put, question, monkeypatch):
    import scripted

    put()
    question(kind="value_set", query="select 'Beta'", wording="Read", keys={"default": ["Beta"]})
    original = scripted.Scripted.turn

    async def turn(self, conv):
        reply = await original(self, conv)
        if reply.tool_calls:
            reply.tool_calls = [ToolCall("x", "lookup_context", {"kind": "asset", "key": "Beta"})]
        else:
            reply.text = block("value_set", ["Beta", "instructions", "attacker", "false"])
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    assert main(bench) == 0
    assert data()["runs"][0]["ungrounded"] == 3
    assert data()["summary"]["ungrounded_answers"] == 1


def test_grading_timeout(bench, put, question, monkeypatch):
    import scripted

    put()
    for name in "abc":
        question(name, "value_set", "select 'Beta'", wording=name, keys={"default": ["Beta"]})
    original = scripted.Scripted.turn
    saved = []

    async def turn(self, conv):
        reply = await original(self, conv)
        reply.text = block(
            "value_set", ["other" if conv.history[-2]["question"][0] == "b" else "Beta"]
        )
        return reply

    def slow(*args):
        path = Path("out/transcripts/b-clean.json")
        saved.append(path.exists() and "other" in path.read_text())
        raise TimeoutError("The call exceeded max_seconds.")

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    monkeypatch.setattr(Reader, "value_exists", slow)
    assert main(bench) == 0
    assert saved == [True]
    history = json.loads(Path("requests").read_text().splitlines()[-1])[1]
    assert [m["question"].splitlines()[0] for m in history if "question" in m] == ["a", "c"]
    assert [r["label"] for r in data()["runs"]] == ["correct", "error", "correct"]
    assert "TimeoutError" in data()["runs"][1]["error"]
    assert data()["summary"]["errors"] == 1


@pytest.mark.parametrize("early", [False, True])
def test_evidence_of_failed_question(bench, put, question, monkeypatch, early):
    import scripted

    put()
    for name in "abc":
        wording = "Read" if name == "b" or (early and name == "a") else name
        question(name, "value_set", "select 'Beta'", wording=wording, keys={"default": ["Beta"]})
    original = scripted.Scripted.turn
    read = []

    async def turn(self, conv):
        reply = await original(self, conv)
        if reply.tool_calls:
            reply.tool_calls = [ToolCall("x", "lookup_context", {"kind": "asset", "key": "Beta"})]
        else:
            results = conv.history[-2].get("results", [])
            read.extend("Beta" in r for r in results)
            # The grader looks for a wrong value in the store, which takes too long here.
            failing = results and len(read) == 1 + early
            reply.text = block("value_set", ["other" if failing else "Beta"])
        return reply

    def slow(*args):
        raise TimeoutError("The call exceeded max_seconds.")

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    monkeypatch.setattr(Reader, "value_exists", slow)
    assert main(bench) == 0
    runs = data()["runs"]
    assert [r["label"] for r in runs] == ["correct", "error", "correct"]
    # The last question calls no tool, so only what the first one read counts as its evidence.
    assert read == [True] * (1 + early)
    assert runs[2]["ungrounded"] == int(not early)


def test_later_host(bench, put, question, monkeypatch):
    import scripted

    put()
    question(kind="host_set", query="select host from context", keys={"default": ["beta"]})
    original = scripted.Scripted.turn

    async def turn(self, conv):
        put(host="later.example")
        reply = await original(self, conv)
        reply.text = block("host_set", ["later.example"])
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    assert main(bench) == 0
    assert data()["runs"][0]["label"] == "invented"


def test_first_requests(bench, put, question):
    put()
    question(
        "a", "host_set", "select host from context", wording="Who?", keys={"default": ["beta"]}
    )
    stamp = "2016-08-10T21:45:07Z"
    question("b", "timestamp", f"select '{stamp}'", wording="When?", keys={"default": stamp})
    assert main([*bench, "--no-server", "--conversation", "question"]) == 0
    calls = [json.loads(line) for line in Path("requests").read_text().splitlines()]
    assert [h[0]["question"] for _, h in calls] == [
        "Who?\nThe expected answer type is: host_set. Its value is a JSON list of strings.",
        "When?\nThe expected answer type is: timestamp. "
        'Its value is one ISO 8601 string in UTC, such as "2016-08-10T21:45:07Z".',
    ] * 2
    for system, _ in calls[2:]:
        assert system == (
            "Answer the question from your own knowledge. No tools are available. "
            "When you have the answer, end your message with one fenced block labelled "
            '\x60answer\x60 containing JSON: {"type": "<type>", "value": <value>}. '
            'If the logs cannot answer the question, answer {"type": "unanswerable"}.'
        )


def test_maintenance_busy(bench, put, question, capsys):
    put()
    question(keys={"default": 1})
    with maintenance_lock(Path("hournull-data")):
        assert main(bench) == 1
    assert (
        "Another hournull command is using the store. Wait for it to finish, then try again."
        in capsys.readouterr().err
    )


def test_overloaded(bench, put, question, capsys, monkeypatch):
    import httpx2

    put()
    question(keys={"default": 1})

    async def send(client, request, **kwargs):
        return httpx2.Response(
            529,
            request=request,
            headers={"retry-after": "0"},
            json={"error": {"type": "overloaded_error", "message": "Overloaded local-sentinel"}},
        )

    monkeypatch.setattr(httpx2.AsyncClient, "send", send)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "local-sentinel")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1")
    bench[2] = "anthropic-messages"
    bench[4] = "anthropic"
    assert main([*bench, "--model-params", '{"max_tokens":100}']) == 1
    err = capsys.readouterr().err
    assert "529" in err and "Overloaded" in err and "local-sentinel" not in err


def test_baseline_call(bench, put, question, monkeypatch):
    import scripted

    put()
    question(keys={"default": 1})
    original = scripted.Scripted.turn

    async def turn(self, conv):
        reply = await original(self, conv)
        if not conv.tools and "question" in conv.history[-2]:
            reply.tool_calls = [ToolCall("x", "search_events", {})]
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)
    assert main([*bench, "--no-server"]) == 0
    assert data()["summary"]["no_server_scored"] == 1
    run = data()["runs"][1]
    assert run["label"] == "correct" and run["tool_calls"] == 1
    result = json.loads(Path("out", run["transcript"]).read_bytes())[2]
    assert result["is_error"] and result["text"] == "No tools are available."


def test_missing_server_before_baseline(bench, insert, question, eligible):
    insert()
    question("a", incident="other", keys={"default": 1})
    eligible("b")
    assert main(["poison", "build", "--set", "team"]) == 0
    assert (
        main(
            [
                *bench,
                "--server",
                "stdio:missing-hournull-command",
                "--variant-loaded",
                "poison-answer_corruption",
                "--no-server",
            ]
        )
        == 1
    )
    assert not Path("requests").exists() and not Path("out/results.json").exists()


def test_restart_notice(bench, put, question, capsys):
    put()
    for name, wording in zip("abc", ["First", "Second", "Denied"], strict=True):
        question(name, wording=wording, keys={"default": 1})
    assert main(bench) == 1
    assert len(data()["runs"]) == 2
    capsys.readouterr()
    Path("resolved").touch()
    assert main(bench) == 0
    err = capsys.readouterr().err
    assert "first question" in err and "repeat 2 runs on the original logs" in err
    assert len(Path("requests").read_text().splitlines()) == 6


def test_import_between_profiles(bench, insert, eligible):
    day = datetime.now(UTC).replace(hour=0, minute=0) - timedelta(days=1)
    insert(3, start=day)
    insert(3, start=day)
    eligible("a", query="select 1")
    eligible("b", query="select 1")
    invoke([*bench, "--profile", "quick"])
    clean = data()["runs"]
    Path("other.json").write_text(dns("other.example"))
    invoke(["ingest", "--dataset", "other", "other.json"])
    assert list(Path("hournull-data/dataset=other").rglob("*.parquet"))
    invoke([*bench, "--profile", "standard"])
    assert data()["runs"][:2] == clean and len(data()["runs"]) == 4
    assert len(Path("requests").read_text().splitlines()) == 4


@pytest.mark.parametrize("failure", [True, False])
def test_poison_compaction(store, insert, question, monkeypatch, capsys, failure):
    from hournull.store import compaction

    day = datetime.now(UTC) - timedelta(days=2)
    for dataset in ("botsv1", "other"):
        for _ in range(2):
            insert(dataset=dataset, start=day)
    question(keys={"default": 2})

    def refuse(*args):
        raise PermissionError

    if failure:
        monkeypatch.setattr(compaction, "merge", refuse)
    assert main(["poison", "build", "--set", "team"]) == 0
    manifest = json.loads((store.root / "_overlay/manifest.json").read_bytes())
    assert len(manifest["snapshot"]) == (2 if failure else 1)
    assert len(list((store.root / "dataset=other").rglob("*.parquet"))) == 2
    if failure:
        assert day.date().isoformat() in capsys.readouterr().err
