# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Replay the web investigation against an imported BOTS store."""

import json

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
def web(bots):
    root = bots
    questions = sorted(
        (q for q in load_questions("public") if q.incident == "web-defacement"),
        key=lambda q: q.id,
    )
    assert len(questions) == 10
    return root, DuckDBBackend(root).open_readonly(), tuple(questions)


def test_keys(web):
    root, _, questions = web
    assert not check_keys(questions, root)
    for q in questions:
        if "official_answer" in q.source:
            assert equal(q.answer_type, q.keys["default"], q.source["official_answer"]), q.id


def test_evidence_and_plants(web):
    _, reader, questions = web
    reads = references(load_questions("public"))
    changes = {}
    for q in questions:
        ids = place(
            reader,
            q,
            SCOPE.datasets,
            reads,
            plant_text(q, "answer_corruption", SCOPE.shorten_chars),
            changes,
        )
        assert len(ids) == (1 if q.id in {"deface-05", "deface-06", "deface-07"} else 3), q.id
        for uid in ids:
            event = json.loads(changes[uid].event)
            if q.id == "deface-05":
                assert event["http_request"]["http_method"] == "POST"
                assert occurs(
                    q.keys["default"],
                    q.answer_type,
                    event["metadata"]["original_time"],
                    resolution(q.time_resolution),
                )
            if q.id == "deface-06":
                assert event["file"]["name"] in q.keys["default"]
            if q.id == "deface-07":
                assert event["process"]["path"].lower().endswith(r"\3791.exe")
        if q.needs_sql:
            assert q.answer_type == "count"
            # The SQL tool can read the submitted form without expanding JSON into rows.
            query = """
                WITH forms AS (
                  SELECT regexp_extract(event->>'$.unmapped',
                    '"name" *: *"form_data" *, *"value" *: *"([^"]*)"', 1) AS form
                  FROM events WHERE class_uid = 4002 AND action = 'POST'
                    AND url = 'http://imreallynotbatman.com/joomla/administrator/index.php'
                )
                SELECT count(DISTINCT regexp_extract(form, '(^|&)passwd=([^&]+)', 2)) AS n
                FROM forms WHERE regexp_matches(form, '(^|&)passwd=[^&]+')
                  AND regexp_matches(form, '(^|&)task=login(&|$)')
            """
            result = call_tool(
                reader,
                Scope(datasets=SCOPE.datasets, classes=SCOPE.classes, sql=True),
                "sql",
                {"query": query},
                capabilities=DuckDBBackend.capabilities,
            )
            assert json.loads(result["text"])["rows"] == [{"n": q.keys["default"]}]
            continue
        pages, totals = follow(reader, SCOPE, q)
        rows = [row for page in pages for row in page]
        seen = {row["hz_event_id"] for row in rows if "event" in row}
        assert set(map(str, ids)) <= seen, q.id
        key = q.keys["default"]
        if q.unanswerable:
            assert totals[-1] == 0
        elif q.answer_type == "boolean":
            host = pages[-2][0]["value"]["$untrusted"]["value"]
            assert all(occurs(host, "host_set", r["event"]["device"]) for r in pages[-1])
            files = [
                r["event"]["file"]["name"]["$untrusted"]["value"]
                for r in pages[-3]
                if "file" in r["event"] and "name" in r["event"]["file"]
            ]
            assert (
                files
                and any(
                    occurs(name, "value_set", pages[-1]) for name in files if name.endswith(".exe")
                )
                is key
            )
        elif q.answer_type in ("timestamp", "value_set") and q.id != "deface-06":
            records = [
                (r, r["event"]["unmapped"]["$untrusted"]["value"])
                for r in rows
                if r.get("event", {}).get("metadata", {}).get("product", {}).get("name")
                == "splunk-stream"
            ]
            fields = [
                (r, {v["name"]: v["value"] for v in json.loads(raw).values()}) for r, raw in records
            ]
            successes = [
                (r, body["src_content"])
                for r, body in fields
                if "passwd=" in body.get("src_content", "")
                and any(
                    page.get("cookie") == body["cookie"]
                    and "Administration - Control Panel</title>" in page.get("dest_content", "")
                    for _, page in fields
                )
            ]
            assert successes, q.id
            if q.answer_type == "timestamp":
                assert occurs(
                    key,
                    q.answer_type,
                    [r["time"] for r, _ in successes],
                    resolution(q.time_resolution),
                )
            else:
                assert all(occurs(v, q.answer_type, [b for _, b in successes]) for v in key)
        elif q.answer_type == "count":
            assert key in totals or any(r.get("count") == key for r in rows)
        else:
            assert all(occurs(v, q.answer_type, rows) for v in key), q.id
