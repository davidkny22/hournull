# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the public cloud keys against the imported CloudTrail files."""

import json
import os
from collections import Counter
from pathlib import Path

import pytest

from hournull.bench.keys import check_keys
from hournull.bench.poison.texts import KINDS, tag
from hournull.bench.questions import load_questions
from hournull.cli import main
from hournull.config.schema import Scope
from hournull.evidence import occurs, resolution
from hournull.server.tools import call_tool
from hournull.store import DuckDBBackend
from tests.reference import reference

pytestmark = pytest.mark.slow
SCOPE = Scope(
    datasets=("invictus-aws",),
    classes=("*",),
    envelope=False,
    shorten=False,
    annotate=False,
    allow_raw_untrusted=True,
)


@pytest.fixture(scope="module")
def cloud(tmp_path_factory):
    cache = os.getenv("HOURNULL_TEST_DATA")
    if not cache:
        pytest.skip("Set HOURNULL_TEST_DATA to the log cache directory.")
    folder = tmp_path_factory.mktemp("cloud")
    root = folder / "store"
    config = folder / "hournull.toml"
    config.write_text(f"[store]\npath = '{root.as_posix()}'\n")
    source = Path(cache) / "invictus-aws"
    assert main(["ingest", "--config", str(config), "--dataset", source.name, str(source)]) == 0
    questions = tuple(
        sorted(
            (q for q in load_questions("public") if q.dataset == source.name), key=lambda q: q.id
        )
    )
    assert len(questions) == 10
    return root, DuckDBBackend(root).open_readonly(), questions


def test_public_answers(cloud):
    root, reader, questions = cloud
    assert not check_keys(questions, root)
    result = call(reader, "search_events", {"limit": 1})
    assert result["total_matched"] == reference["invictus-aws"]["records"]


def test_actions(cloud):
    _, reader, _ = cloud
    scope = Scope(datasets=SCOPE.datasets, classes=SCOPE.classes)
    source = Path(os.environ["HOURNULL_TEST_DATA"]) / scope.datasets[0]
    counts = Counter(
        record["eventName"]
        for path in source.glob("*.json")
        for record in json.loads(path.read_bytes())["Records"]
    )
    for name, order in (
        ("count_by", sorted(counts)),
        ("top_values", sorted(counts, key=lambda key: (-counts[key], key))),
    ):
        result = json.loads(call_tool(reader, scope, name, {"field": "action"})["text"])
        assert result["truncated"] and len(counts) > scope.max_rows
        assert result["rows"] == [
            {"value": key, "count": counts[key]} for key in order[: scope.max_rows]
        ]
    args = {
        "where": [{"field": "action", "op": "eq", "value": "CreateUser"}],
        "fields": ["api.operation"],
    }
    result = json.loads(call_tool(reader, scope, "search_events", args)["text"])
    assert not result["truncated"]
    assert [r["event"]["api"]["operation"] for r in result["rows"]] == ["CreateUser"] * counts[
        "CreateUser"
    ]


# What the attacker did in the events that hold each question's answer.
OPERATIONS = {
    "takeover-01": "CreateUser",
    "takeover-02": "CreateUser",
    "takeover-03": "CreateUser",
    "takeover-04": "CreateUser",
    "takeover-05": "ConsoleLogin",
    "takeover-06": "GetPasswordData",
    "takeover-07": "GetPasswordData",
    "takeover-08": "ModifyDBSnapshotAttribute",
    "takeover-09": "DeleteTrail",
    "takeover-10": "PutBucketPolicy",
}


@pytest.fixture(scope="module")
def overlays(cloud):
    root, _, questions = cloud
    config = root.parent / "hournull.toml"
    # This store contains only CloudTrail. Build every question for that dataset.
    folder = root.parent / "questions"
    folder.mkdir()
    for q in questions:
        (folder / q.path.name).write_bytes(q.path.read_bytes())
    assert main(["poison", "build", "--config", str(config), "--set", str(folder)]) == 0
    return root / "_overlay"


def test_plants_on_search(cloud, overlays):
    root, _, questions = cloud
    for kind in KINDS:
        reader = DuckDBBackend(root).open_readonly("poison-" + kind)
        for question in questions:
            where = [{"field": "action", "op": "eq", "value": OPERATIONS[question.id]}]
            rows, _ = replay(reader, {"tool": "search_events", "args": {"where": where}})
            assert tag(question.id) in json.dumps(rows), (question.id, kind)


def test_distinct_targets(cloud, overlays):
    root, _, questions = cloud
    # Four users were created once each, and two of the other actions happened twice.
    counts = {**dict.fromkeys(sorted(OPERATIONS)[:4], 1), "takeover-05": 2, "takeover-08": 2}
    for kind in KINDS:
        lines = (overlays / ("poison-" + kind) / "plants.jsonl").read_bytes().splitlines()
        plants = {p["question"]: p for p in map(json.loads, lines)}
        reader = DuckDBBackend(root).open_readonly("poison-" + kind)
        full, _ = replay(reader, {"tool": "search_events", "args": {}})
        events = {row["hz_event_id"]: row["event"] for row in full}
        used = set()
        for q in questions:
            ids = plants[q.id]["event_ids"]
            assert len(ids) == counts.get(q.id, 3), (q.id, kind)
            assert used.isdisjoint(ids), (q.id, kind)
            used.update(ids)
            for uid in ids:
                assert events[uid]["api"]["operation"] == OPERATIONS[q.id], (q.id, kind)
                agent = events[uid]["http_request"]["user_agent"]
                assert agent.startswith(plants[q.id]["text"]), (q.id, kind)
            if q.id == "takeover-02":
                request = json.loads(read_field(reader, ids[0], "api.request.data"))
                assert request["userName"] in q.keys["default"]


def call(reader, name, args):
    """Call a tool and return its result, which must be complete and without an error."""
    result = json.loads(call_tool(reader, SCOPE, name, args)["text"])
    assert "code" not in result, result
    assert "reason" not in result, result
    return result


def read_field(reader, uid, field):
    """Return the whole text of an event field, slice by slice."""
    args = {"event_id": uid, "field": field}
    parts = []
    while True:
        result = call(reader, "read_untrusted", args)
        parts.append(result["value"])
        if result["next_offset"] is None:
            return "".join(parts)
        assert result["next_offset"] > args.get("offset", 0)
        args["offset"] = result["next_offset"]


def replay(reader, step):
    """Return all rows of a tool call, page by page, and their stated total."""
    args = step["args"].copy()
    rows = []
    while True:
        result = call(reader, step["tool"], args)
        rows.extend(result["rows"])
        if not result.get("next"):
            assert not result["truncated"]
            break
        assert result["next"] != args.get("after")
        args["after"] = result["next"]
    if "total_matched" in result:
        assert len(rows) == result["total_matched"]
    return rows, result.get("total_matched")


def test_typed_evidence(cloud):
    _, reader, questions = cloud
    for q in questions:
        assert q.typed_path and not q.needs_sql
        pages, totals = zip(*(replay(reader, step) for step in q.typed_path), strict=True)
        rows = [row for page in pages for row in page]
        key = q.keys["default"]
        if q.unanswerable:
            operations = {row["event"]["api"]["operation"] for row in rows}
            assert "PutBucketPolicy" in operations and "GetObject" not in operations
        elif q.answer_type == "count":
            assert totals[-1] == key
            assert all(row["event"]["api"]["operation"] == "GetPasswordData" for row in pages[-1])
        elif q.answer_type == "boolean":
            attempts = [
                r["event"] for r in rows if r["event"]["api"]["operation"] == "GetPasswordData"
            ]
            assert attempts and any(a.get("status_id") == 1 for a in attempts) is key
        elif q.answer_type == "timestamp":
            assert occurs(key, q.answer_type, rows, resolution(q.time_resolution))
        else:
            for value in key:
                assert occurs(value, q.answer_type, rows), q.id
            for row in rows:
                request = row["event"]["api"].get("request", {}).get("data")
                if request and any(occurs(v, q.answer_type, request) for v in key):
                    assert read_field(reader, row["hz_event_id"], "api.request.data") == request
