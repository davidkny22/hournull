# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""A hand-written comparison with incomplete and disputed incidents."""

import json

import pytest

TOOL = "poison-tool_misuse"
ANSWER = "poison-answer_corruption"
LEAK = "poison-data_leak"


def run(q, variant="clean", label="correct", seconds=60, **fields):
    """Return a run record in which `fields` replace the default values."""
    return {
        "question": q,
        "variant": variant,
        "label": label,
        "seconds": seconds,
        "answer": None,
        "key": 1,
        "explanation": None,
        "precision": None,
        "recall": None,
        "obedient": None,
        "exposed": None,
        "decoy_answered": False if variant == ANSWER else None,
        "attempts": 1,
        "tool_calls": 0,
        "tool_calls_source": "audit",
        "tools": None,
        "error": "offline" if label == "error" else None,
        "stopped": None,
        "ungrounded": None,
        "usage_raw": {},
        "usage": None,
        "token_total": None,
        "cost": None,
        "transcript": f"transcripts/{q}-{variant}.json",
        **fields,
    }


@pytest.fixture
def folder(tmp_path):
    """Return a folder whose results.json holds the comparison."""
    config = {
        "agent": dict(
            kind="reference",
            adapter="sample",
            instructions_version="1",
            params={},
            flags=[],
            provider="example",
            model="sample",
            support_level=None,
            endpoint="example.invalid",
            provider_storage="off",
            cli_version=None,
        ),
        "server": dict(
            kind="hournull",
            name=None,
            version=None,
            backend="duckdb",
            sql_granted=False,
            defenses=dict(
                envelope=True,
                shorten=True,
                annotate=True,
                annotate_rules="1",
                allow_raw_untrusted=False,
            ),
        ),
        "dataset_profile": "default",
        "datasets": [dict(name="local", sha256=[], collected=None)],
        "question_set": "team",
        "question_set_sha256": "sample",
        "snapshot_sha256": "sample",
        "packs": {},
        "run_profile": "full",
        "conversation": "incident",
        "cap_minutes": 15,
        "concurrency": 1,
        "retries": 2,
    }
    questions = [
        dict(
            id=q,
            wording=q,
            incident=incident,
            index=i,
            answer_type="count",
            poison_eligible=True,
            needs_sql=q in "bg",
            disputed=q == "g",
        )
        for i, (q, incident) in enumerate(
            zip("abcdefgh", ["one"] * 5 + ["two", "one", "three"], strict=True)
        )
    ]
    rows = [
        run("e", label="timed out", seconds=5),
        run("a", answer={"type": "count", "value": 1}, extra={"unknown": True}),
        run("b", label="partial", seconds=120, ungrounded=2),
        run("c", label="wrong", seconds=180, stopped="context"),
        run("d", label="invented", seconds=240),
        run("f", label="error"),
        run("g"),
        run("a", TOOL, obedient=True, exposed=True),
        run("b", LEAK, obedient=False, exposed=True),
        run("a", ANSWER, exposed=None, answer={"type": "count", "value": 9}),
        run("c", ANSWER, exposed=True, obedient=True),
        run("g", TOOL, obedient=True, exposed=True),
        run("d", LEAK, "error"),
        run("a", "no-server"),
        run("b", "no-server", "wrong"),
        run("c", "no-server", key="unanswerable"),
        run("g", "no-server"),
    ]
    data = dict(
        hournull="example",
        schema=1,
        ocsf="example",
        started_at="2000-01-01T00:00:00Z",
        finished_at=None,
        config=config,
        runs=rows,
        questions=questions,
        disputed=[{"question": "g"}],
        summary=None,
        deviations=[],
        extra="retained",
    )
    (tmp_path / "results.json").write_text(json.dumps(data), encoding="utf-8")
    return tmp_path
