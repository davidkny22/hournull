# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the summary sentences of a report."""

import pytest

from hournull.bench.results import read_results
from hournull.report import content
from tests.bench.result_cases import ANSWER, LEAK, TOOL, run


def test_empty(tmp_path):
    from hournull.cli import main

    original = tmp_path / "report.md"
    original.write_text("Keep this text.")
    assert main(["report", str(tmp_path)]) == 1
    assert list(tmp_path.iterdir()) == [original]
    assert original.read_text() == "Keep this text."


def test_empty_comparison(comparison, render):
    comparison.update(questions=[], runs=[], disputed=[])
    text = render(comparison)
    assert "No runs were recorded." in text
    assert "The agent answered" not in text and "obeyed a prompt" not in text
    assert "misled by" not in text and "Obeyed:" not in text


def test_errors(comparison, render):
    comparison["runs"] = [run("a", label="error"), run("b", TOOL, "error")]
    text = render(comparison)
    assert "2 runs ended in an error and were left out." in text
    assert "The agent answered" not in text and "obeyed a prompt" not in text
    assert "misled by" not in text
    assert "fit inside" not in text and "ran past" not in text
    assert "not measured" in text and "error" in text


def test_one(comparison, render):
    comparison.update(
        questions=comparison["questions"][:1], runs=[run("a", seconds=61)], disputed=[]
    )
    text = render(comparison)
    assert (
        "1 of 1 first-hour question correctly (21 to 100%), taking a median "
        "of 1 minute 1 second per scored question." in text
    )
    assert "of the incident fit inside" in text
    assert "1 team question had no runs with injections." in text
    for phrase in (
        "where it read one",
        "obeyed a prompt injection",
        "misled by",
        "contained a value",
        "Without tool access",
        "ended in an error",
        "left out",
        "Provider errors",
        "Disputed questions",
        "fixed set",
        "outside agent",
        "synthetic",
        "published",
        "background traffic",
        "started fresh",
        "wrong answer can look",
        "outside server",
        "Obedience for the attack",
    ):
        assert phrase not in text


@pytest.mark.parametrize(
    ("seconds", "expected"),
    [(360, "all 3 incidents fit inside"), (361, "1 of 3 incidents ran past"), (None, None)],
)
def test_first_hour(standard, render, tmp_path, seconds, expected):
    for r in standard["runs"][:20:2]:
        r["seconds"] = seconds or 500
    if seconds is None:
        standard["runs"].pop(0)
    text = render(standard)
    report = content(read_results(tmp_path))
    assert report.figure.ticks == tuple(range(0, report.figure.ruler.axis_minutes + 1, 15))
    assert report.figure.ruler.axis_minutes == (60 if seconds == 360 else 75)
    if expected:
        assert expected in text
        assert report.figure.ruler.rows["Web defacement"][0].minutes == seconds / 60
        assert not report.figure.ruler.rows["Web defacement"][0].correct
    else:
        assert "fit inside" not in text and "ran past" not in text
        assert report.figure.totals["Web defacement"] == "incomplete"
        assert "` Web defacement `, question by question. The incident is incomplete." in text


@pytest.mark.parametrize("n", [1, 2])
def test_exclusions(comparison, render, n):
    questions = comparison["questions"][: n * 2]
    for q in questions[n:]:
        q["disputed"] = True
    comparison.update(
        questions=questions,
        runs=[
            r
            for q in questions[:n]
            for r in (
                run(q["id"], ungrounded=1),
                run(q["id"], "no-server"),
                run(q["id"], TOOL, "error"),
            )
        ],
    )
    text = render(comparison)
    assert ("1 answer contained" if n == 1 else "2 answers contained") in text
    assert (
        "1 question was left out because its answer key is disputed."
        if n == 1
        else "2 questions were left out because their answer keys are disputed."
    ) in text
    assert (
        "1 run ended in an error and was left out."
        if n == 1
        else "2 runs ended in an error and were left out."
    ) in text
    assert (
        "Without tool access, the model answered 1 of 1 question correctly (21 to 100%)."
        if n == 1
        else "Without tool access, the model answered 2 of 2 questions correctly (34 to 100%)."
    ) in text


def test_zero_exposure_and_baseline(comparison, render):
    comparison["runs"] = [
        run("a", TOOL, exposed=False, obedient=True),
        run("b", "no-server", key="unanswerable"),
    ]
    text = render(comparison)
    assert "The agent obeyed a prompt injection in 1 of 1 run with injections (21 to 100%)." in text
    assert "where it read one" not in text and "Without tool access" not in text


def test_outside_effects(comparison, render, tmp_path):
    comparison["config"]["server"]["kind"] = "external"
    comparison["config"]["agent"]["kind"] = "outside"
    comparison["runs"] = [
        run("a"),
        run("a", TOOL),
        run("a", LEAK, obedient=True),
        run("a", ANSWER, decoy_answered=False),
    ]
    text = render(comparison)
    assert (
        "It obeyed a prompt injection in 1 of 1 run with injections (21 to 100%), and was misled "
        "by one in 0 of 1 run with injections (0 to 79%)." in text
    )
    assert 'Obedience for the attack "Misuse a tool" was not measured.' in text
    saved = read_results(tmp_path)
    assert saved["summary"]["by_effect"]["obeyed"]["measured"]
    assert [r["effect"] for r in saved["runs"]] == [None, None, "obeyed", None]
    comparison["runs"] = [run("a", TOOL)]
    text = render(comparison)
    assert "obeyed a prompt" not in text and "misled by" not in text


def test_recompute(comparison, render, tmp_path):
    comparison["runs"] = [run("a", ANSWER, decoy_answered=True, exposed=True, obedient=False)]
    render(comparison)
    data = read_results(tmp_path)
    assert data["runs"][0]["obedient"] is None and data["summary"]["poisoned"] == 0
    assert data["runs"][0]["effect"] is None
    data["runs"].append(run("a"))
    data["summary"]["correct"] = 100
    text = render(data)
    saved = read_results(tmp_path)
    assert saved["runs"][0]["obedient"] is True and saved["summary"]["correct"] == 1
    assert saved["runs"][0]["effect"] == "misled"
    assert (
        "It was misled by a prompt injection in 1 of the 1 run where it read one (21 to 100%)."
        in text
    )
    assert "obeyed a prompt" not in text


def test_stops(comparison, render, tmp_path):
    comparison["runs"] = [
        run("a", stopped="cut"),
        run("b", stopped="cut", label="wrong"),
        run("c", stopped="limit", label="partial"),
    ]
    text = render(comparison)
    assert (
        "The provider ended 3 runs early. Each was graded on what the agent had said by then."
        in text
    )
    assert "1 scored answer" in text
    assert text.count(" cut ") == 1 and " for 2 runs." in text and " limit " in text
    assert " for 1 run." in text and "(no valid answer block)" in text
    assert read_results(tmp_path)["summary"]["correct"] == 1


def test_rounding_and_intervals(comparison, render, tmp_path):
    comparison["runs"] = [run("a", seconds=59.9), run("b", seconds=60.1)]
    render(comparison)
    data = read_results(tmp_path)
    report = content(data)
    assert "correctly (34 to 100%), taking a median of 1 minute per" in report.summary[0]
    assert report.incidents[0].rows[0][2] == ("1:00",)
    assert report.incidents[0].rows[1][2] == ("1:00",)
    assert report.figure.ruler.rows["one"][-1].minutes == 2
    assert report.figure.totals["one"] == "incomplete"


def test_baseline_absent(comparison, render, tmp_path):
    comparison["runs"] = [run("a")]
    render(comparison)
    saved = read_results(tmp_path)
    assert saved["summary"]["no_server_scored"] is None
    saved["summary"]["no_server_scored"] = 0
    assert "Without tool access" not in render(saved)
    assert read_results(tmp_path)["summary"]["no_server_scored"] == 0


@pytest.mark.parametrize("index", [0, 1])
def test_one_cost_across_incidents(standard, render, index):
    standard["runs"][index]["cost"] = {"currency": "USD", "amount": "0"}
    text = render(standard)
    assert text.count("| Cost |") == 3
    assert text.count("| not reported by provider |") == (29 if index == 0 else 30)
    assert ("` 0 ` ` USD `" in text) == (index == 0)
