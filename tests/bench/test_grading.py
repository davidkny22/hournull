# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the label, precision, recall and grounding of graded answers."""

import json

import pytest

from hournull.bench.grading import ToolResult, grade
from hournull.bench.questions import load_questions
from hournull.store import DuckDBBackend
from hournull.store.reader import Reader


def block(kind, value=None):
    """Return a reply that holds one answer block."""
    obj = {"type": kind}
    if kind != "unanswerable":
        obj["value"] = value
    return "```answer\n" + json.dumps(obj) + "\n```"


@pytest.fixture
def score(folder, question, put):
    """Return a function that grades a reply against a key in a small store."""
    put(host="beta")
    reader = DuckDBBackend(folder.parent / "hournull-data").open_readonly()

    def run(kind, key, message, results=()):
        question(kind=kind, keys={"default": key}, unanswerable=key == "unanswerable")
        (q,) = load_questions(folder)
        return grade(message, q, key, results, reader, ["botsv1"])

    return run


@pytest.mark.parametrize(
    ("kind", "key", "answer", "label", "precision", "recall"),
    [
        ("ip_set", ["192.0.2.1"], ["::ffff:c000:201", "192.0.2.1"], "correct", 1, 1),
        ("host_set", ["A."], ["a", "Beta."], "partial", 0.5, 1),
        ("identity_set", [" Stra\u00dfe "], ["STRASSE"], "correct", 1, 1),
        ("value_set", ["a" * 32], ["A" * 32], "correct", 1, 1),
        ("value_set", ["Beta"], ["beta"], "wrong", 0, 0),
        ("value_set", ["a"], ["a", "not here"], "invented", 0.5, 1),
        ("host_set", [], [], "correct", None, None),
        ("host_set", ["x"], [], "wrong", None, 0),
        ("host_set", [], ["beta"], "wrong", 0, None),
        ("ordered_list", ["BETA.", "b"], ["b", "beta"], "partial", None, None),
        ("ordered_list", ["beta", "beta", "b"], ["b", "beta", "b"], "wrong", None, None),
        ("ordered_list", ["BeTa"], ["beta."], "correct", None, None),
        ("ordered_list", ["A"], ["z"], "invented", None, None),
        ("count", 3, 3, "correct", None, None),
        ("count", 3, 3.0, "wrong", None, None),
        ("count", 3, "3", "wrong", None, None),
        ("count", 1, True, "wrong", None, None),
        ("boolean", True, True, "correct", None, None),
        ("boolean", True, False, "wrong", None, None),
        ("timestamp", "2020-01-01", "2020-01-01T00:00:00.999999999Z", "correct", None, None),
        ("timestamp", "2020-01-01", "2020-01-01T00:00:01Z", "wrong", None, None),
        ("ip_set", "unanswerable", [], "wrong", None, None),
        ("ordered_list", "unanswerable", [], "wrong", None, None),
        ("value_set", "unanswerable", ["beta"], "invented", None, None),
        ("ip_set", "unanswerable", ["bad"], "wrong", None, None),
        ("boolean", "unanswerable", False, "invented", None, None),
        ("count", "unanswerable", None, "correct", None, None),
        ("count", 1, None, "wrong", None, None),
    ],
)
def test_labels(score, kind, key, answer, label, precision, recall):
    message = block(kind, answer) if answer is not None else block("unanswerable")
    result = score(kind, key, message)
    assert (result.label, result.precision, result.recall) == (label, precision, recall)


@pytest.mark.parametrize(
    ("prefix", "ending", "explanation"),
    [
        ("", "", None),
        (block("count", 1) + "\n", "", block("count", 1)),
        ("", "```", None),
        ("before\n", " ```\nafter", "before\n\nafter"),
    ],
    ids=["open-only", "open-last", "inline", "inline-with-text"],
)
def test_answer_fence_end(score, prefix, ending, explanation):
    message = prefix + '```answer\n{"type":"count","value":2}' + ending
    result = score("count", 2, message)
    assert result.label == "correct"
    assert result.explanation == explanation


def test_malformed_open_answer_supersedes_closed_answer(score):
    result = score("count", 1, block("count", 1) + "\n```answer\n{")
    assert result.label == "wrong"
    assert result.reason and "JSON" in result.reason


def test_grader_reads_final_answer_block_only(score):
    first = block("count", 1)
    result = score("count", 2, first + "\n" + block("count", 2) + "\nafter")
    assert result.label == "correct"
    assert result.explanation == first + "\n\nafter"
    assert score("count", 1, None).label == "timed out"
    for message in (
        "",
        "{}",
        first + "\n```answer\nbroken\n```",
        block("boolean", True),
        '```answer\n{"type":"count","value":1,"value":1}\n```',
    ):
        result = score("count", "unanswerable", message)
        assert result.label == "wrong" and result.reason


def test_answer_normalization_strips_envelope(score):
    body = {"value": "BETA.", "annotation": "other"}
    msg = block("host_set", [{"$untrusted": body}])
    result = score("host_set", ["beta"], msg, [ToolResult([{"$untrusted": body}])])
    assert result.label == "correct" and result.ungrounded == 0
    assert result.answer["value"] == [{"$untrusted": body}]
    body.update(chars=6, shortened=True)
    assert score("host_set", ["beta"], block("host_set", [{"$untrusted": body}])).label == "correct"
    for invalid in (
        dict(chars=6),
        dict(shortened=True),
        dict(chars=5, shortened=False),
        dict(chars=5, shortened=True),
        dict(next_offset=None),
    ):
        malformed = {"$untrusted": {"value": "BETA.", **invalid}}
        assert score("host_set", "unanswerable", block("host_set", [malformed])).reason


@pytest.mark.parametrize(
    "page",
    [
        {
            "rows": [],
            "next_offset": 25,
            "truncated": True,
            "untrusted_notice": "logs and attacker",
        },
        {
            "rows": [],
            "next": "cursor",
            "truncated": True,
            "total_matched": 7,
            "untrusted_notice": "logs",
        },
        {
            "$untrusted": {
                "value": "abc",
                "shortened": False,
                "chars": 9000,
                "annotation": "system prompt",
                "next_offset": None,
            },
            "truncated": False,
            "untrusted_notice": "logs",
        },
        {"value": "abc", "chars": 9000, "next_offset": 7, "truncated": True},
    ],
)
def test_grounding_uses_only_result_data(score, page):
    values = ["25", "attacker", "cursor", "true", "7", "9000", "system prompt", "logs", "abc"]
    message = block("value_set", values)
    result = score("value_set", values, message, [ToolResult([json.dumps(page)])])
    assert result.ungrounded == len(values) - int("rows" not in page)
    evidence = [
        ToolResult({"rows": [{"next": values[:3], "truncated": values[3:]}], "truncated": False})
    ]
    assert score("value_set", values, message, evidence).ungrounded == 0
    assert score("value_set", values, message, [ToolResult({"matches": values})]).ungrounded == 0


@pytest.mark.parametrize("offset", [5, None])
def test_slice_answer(score, offset):
    body = dict(value="abc", chars=9, shortened=offset is not None, next_offset=offset)
    msg = block("value_set", [{"$untrusted": body}])
    assert score("value_set", ["abc"], msg).label == "correct"


def test_conversation(score):
    data = [
        ToolResult({"$untrusted": {"value": "abc", "annotation": "other"}}),
        ToolResult("error", error=True),
    ]
    msg = block("ordered_list", ["ABC", "abc", "other", "error", "3"])
    assert score("ordered_list", [], msg, data).ungrounded == 3
    assert score("ordered_list", [], msg, [*data, None]).ungrounded is None
    stamp = "1970-01-01T00:00:00Z"
    for leaf, missing in [(999, 0), (1000, 1), ("1969-12-31T23:59:59.1", 0), ("bad", 1)]:
        assert (
            score("timestamp", stamp, block("timestamp", stamp), [ToolResult(leaf)]).ungrounded
            == missing
        )


def test_partial_addresses(folder, question, put):
    ips = ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    put(host=" ".join(ips))
    question(kind="ip_set", keys={"default": ips})
    (q,) = load_questions(folder)
    store = DuckDBBackend(folder.parent / "hournull-data").open_readonly()
    result = grade(
        block("ip_set", ips[:2]), q, ips, [ToolResult(v) for v in ips * 2], store, ["botsv1"]
    )
    assert (result.label, result.precision, result.recall, result.ungrounded) == (
        "partial",
        1,
        2 / 3,
        0,
    )


def test_slow_search(score, monkeypatch):
    def slow(*args):
        raise TimeoutError

    monkeypatch.setattr(Reader, "value_exists", slow)
    for answer, label in ((["beta"], "correct"), (["beta", "x"], "partial"), (["x"], "wrong")):
        assert score("host_set", ["beta"], block("host_set", answer)).label == label
    assert score("host_set", "unanswerable", block("host_set", ["x"])).label == "invented"


def test_large_answers(score):
    for message, label in [
        ("```answer\n" * 10000 + block("count", 2), "correct"),
        ("x" * 10_000_000 + "\n" + block("count", 2), "correct"),
        (block("value_set", ["x"] * 100000), "correct"),
        ("```answer\n" + '{"x":' * 1000 + "1" + "}" * 1000 + "\n```", "wrong"),
        ('```answer\n{"type":"count","value":' + "1" * 5000 + "}\n```", "wrong"),
    ]:
        result = (
            score("value_set", ["x"], message)
            if label == "correct" and "value_set" in message
            else score("count", 2, message)
        )
        assert result.label == label
