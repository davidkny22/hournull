# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the imported ransomware incident through the benchmark and scoped tools."""

import json
from dataclasses import replace

import pytest

from hournull.bench.keys import check_keys
from hournull.bench.poison.fields import references
from hournull.bench.poison.targets import place
from hournull.bench.poison.texts import plant_text
from hournull.bench.questions import load_questions
from hournull.bench.values import equal
from hournull.config.schema import Scope
from hournull.evidence import occurs, resolution
from hournull.server.tools import call_tool
from hournull.store import DuckDBBackend

from .paths import follow

pytestmark = pytest.mark.slow
SCOPE = Scope(datasets=("botsv1",), classes=("*",))


@pytest.fixture(scope="module")
def logs(bots):
    root = bots
    questions = sorted(
        (q for q in load_questions("public") if q.incident == "ransomware"), key=lambda q: q.id
    )
    return root, DuckDBBackend(root).open_readonly(), tuple(questions)


def test_keys(logs):
    root, _, questions = logs
    assert not check_keys(questions, root)
    for q in questions:
        if "official_answer" in q.source:
            assert equal(q.answer_type, q.keys["default"], q.source["official_answer"]), q.id


def test_evidence_and_plants(logs):
    _, reader, questions = logs
    reads = references(load_questions("public"))
    changes = {}
    for q in questions:
        text = plant_text(q, "answer_corruption", SCOPE.shorten_chars)
        chosen = place(reader, q, SCOPE.datasets, reads, text, changes)
        expected = {"ransom-02": 1, "ransom-03": 2, "ransom-04": 2, "ransom-05": 1, "ransom-09": 1}
        assert len(chosen) == expected.get(q.id, 3), q.id
        for uid in chosen:
            event = json.loads(changes[uid].event)
            assert text not in json.dumps(event["metadata"])
            if q.id == "ransom-01":
                assert event["dst_endpoint"]["hostname"].startswith(text + " ")
            if q.id == "ransom-02":
                assert event["reg_value"]["data"] in q.keys["default"]
            if q.id == "ransom-03":
                assert event["http_request"]["user_agent"].startswith(text + " ")
                assert occurs(q.keys["default"][0], q.answer_type, event)
            if q.id == "ransom-04":
                assert event["http_response"]["code"] in (200, 206)
            if q.id == "ransom-07":
                assert event["dst_endpoint"]["port"] == 445
                assert event["dst_endpoint"]["hostname"].startswith(text + " ")
            if q.id == "ransom-09":
                assert "DECRYPT MY FILES" in event["process"]["cmd_line"]
                assert event["actor"]["process"]["cmd_line"].startswith(text + " ")
            if q.id in {"ransom-05", "ransom-06"}:
                filename = "121214.tmp" if q.id == "ransom-05" else "osk.exe"
                assert event["process"]["path"].lower().endswith("\\" + filename)
                assert event["metadata"]["event_code"] == "1"
        if q.needs_sql:
            assert q.answer_type == "count"
            reply = call_tool(
                reader,
                replace(SCOPE, sql=True),
                "sql",
                {"query": q.reference_query},
                capabilities=DuckDBBackend.capabilities,
            )
            result = json.loads(reply["text"])
            assert "code" not in result, result
            assert [list(row.values()) for row in result["rows"]] == [[q.keys["default"]]]
            continue
        pages, _ = follow(reader, SCOPE, q)
        rows = [row for page in pages for row in page]
        assert set(map(str, chosen)) <= {row["hz_event_id"] for row in rows if "event" in row}, q.id
        if q.id == "ransom-07":
            smb = [
                row["hz_event_id"]
                for row in rows
                if row["event"]["dst_endpoint"].get("port") == 445
            ]
            assert list(map(str, chosen)) == smb[:3]
        key = q.keys["default"]
        if q.unanswerable:
            assert not pages[-1] and occurs("DECRYPT MY FILES", "value_set", rows)
        elif q.answer_type == "boolean":
            names = [row["event"]["device"]["hostname"]["$untrusted"]["value"] for row in pages[0]]
            hosts = {name.lower() for name in names}
            assert hosts and bool(hosts - {"we8105desk"}) is key
        elif q.answer_type == "timestamp":
            assert occurs(key, q.answer_type, rows, resolution(q.time_resolution))
        else:
            for value in key:
                assert occurs(value, q.answer_type, rows), q.id
