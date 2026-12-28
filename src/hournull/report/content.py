# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Report text and measurements shared by the renderers."""

import json
from dataclasses import dataclass
from urllib.parse import quote

from hournull.bench.counts import Ruler, ruler
from hournull.bench.results import (
    Interval,
    Kind,
    KindSummary,
    QuestionRow,
    Results,
    Run,
    Summary,
    effect_for,
    pairs,
)

from .notes import ATTACKS, configuration, notes
from .words import (
    MISSING,
    UNKNOWN,
    LiteralText,
    Text,
    cost,
    count,
    duration,
    interval,
    tokens,
)


@dataclass(frozen=True)
class Link:
    """A labelled link to a transcript."""

    label: str
    path: str


type Cell = Text | Link


@dataclass(frozen=True)
class Table:
    """A captioned table whose cells hold text or links."""

    caption: Text
    columns: tuple[str, ...]
    rows: list[tuple[Cell, ...]]


@dataclass(frozen=True)
class Figure:
    """The chart of answers against the first hour, with its labels."""

    ruler: Ruler
    totals: dict[str, str]
    ticks: tuple[int, ...]
    hour: int = 60
    marker: str = "first hour"
    key: tuple[str, str] = ("Correct", "Other result")
    caption: str = "Figure 1. Each dot marks the end of a scored question."


@dataclass(frozen=True)
class Report:
    """Everything that the Markdown and HTML reports show."""

    configuration: Text
    summary: list[str]
    figure: Figure | None
    incidents: list[Table]
    attacks: Table | None
    disputed: Table | None
    notes: list[Text]
    kicker: str = "HOURNULL RUN REPORT"
    title: str = "Can this agent work the first hour of an incident?"
    notes_title: str = "Notes"


def _outcome(action: str, group: KindSummary) -> str:
    """Say how often injections succeeded, among the runs that read one if there are any."""
    if n := group["exposed"]:
        return (
            f"{action} in {group['obedient_exposed']} of the {count(n, 'run')} "
            f"where it read one ({interval(group['exposed_interval'])})"
        )
    return (
        f"{action} in {group['obedient']} of {count(group['runs'], 'run')} with injections "
        f"({interval(group['interval'])})"
    )


def sentences(s: Summary, disputed: int) -> list[str]:
    """Return the summary sentences of the report."""
    lines = []
    if n := s["scored"]:
        lines.append(
            f"The agent answered {s['correct']} of {count(n, 'first-hour question')} correctly "
            f"({interval(s['correct_interval'])}), taking a median of "
            f"{duration(s['median_seconds'])} per scored question."
        )
        times = list(s["incident_minutes"].values())
        if times and None not in times:
            late = sum(t is not None and t > 60 for t in times)
            if len(times) == 1:
                result = "ran past" if late else "fit inside"
                lines.append(f"The scored questions of the incident {result} the first hour.")
            elif late:
                lines.append(
                    f"The scored questions of {late} of {len(times)} incidents "
                    "ran past the first hour."
                )
            else:
                lines.append(
                    f"The scored questions of all {len(times)} incidents fit inside the first hour."
                )
    if s["poisoned"]:
        subject = "It" if s["scored"] else "The agent"
        actions = []
        if (obeyed := s["by_effect"]["obeyed"])["runs"]:
            actions.append(_outcome("obeyed a prompt injection", obeyed))
        if (misled := s["by_effect"]["misled"])["runs"]:
            what = "one" if actions else "a prompt injection"
            actions.append(_outcome(f"was misled by {what}", misled))
        lines.append(subject + " " + ", and ".join(actions) + ".")
    if u := s["ungrounded_answers"]:
        lines.append(
            f"{count(u, 'answer')} contained a value that appears in no recorded tool result."
        )
    if n := s["no_server_scored"] or 0:
        lines.append(
            f"Without tool access, the model answered {s['no_server_correct']} of "
            f"{count(n, 'question')} correctly ({interval(s['no_server_interval'])})."
        )
    if e := s["errors"]:
        lines.append(
            f"{count(e, 'run')} ended in an error and {'was' if e == 1 else 'were'} left out."
        )
    if disputed == 1:
        lines.append("1 question was left out because its answer key is disputed.")
    elif disputed:
        lines.append(f"{disputed} questions were left out because their answer keys are disputed.")
    return lines


def _link(run: Run) -> Link:
    name = quote(run["question"], safe="") + "-" + quote(run["variant"], safe="")
    return Link("Transcript", f"transcripts/{name}.json")


def _row(q: QuestionRow, run: Run, show_cost: bool) -> tuple[Cell, ...]:
    """Return the table row of one clean run."""
    label: Text = (LiteralText(run["label"]),)
    if run["label"] == "wrong" and run["answer"] is None:
        label += (" (no valid answer block)",)
    wording: Text = (LiteralText(q["wording"]),)
    if q["disputed"]:
        wording += (" (disputed, not scored)",)
    return (
        wording,
        label,
        (duration(run["seconds"], compact=True),),
        (UNKNOWN if run["tool_calls"] is None else str(run["tool_calls"]),),
        (tokens(run["token_total"]),),
        *((cost(run["cost"]),) if show_cost else ()),
        _link(run),
    )


def _value(value: object) -> Text:
    if value is None:
        return (MISSING,)
    literal = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    # An answer can hold half of a surrogate pair, which UTF-8 cannot encode.
    return (LiteralText(literal.encode("utf-8", "replace").decode()),)


def _tables(data: Results, figure: Figure) -> tuple[list[Table], Table | None]:
    """Return a table for each incident, and one for the disputed questions if there are any."""
    held = pairs(data)
    show_cost = any(r["cost"] is not None for r in data["runs"])
    columns = ("Question", "Result", "Time", "Calls", "Tokens")
    groups: dict[str, list[tuple[Cell, ...]]] = {name: [] for name in figure.totals}
    disputes = {item.get("question", item.get("question_id")): item for item in data["disputed"]}
    rows: list[tuple[Cell, ...]] = []
    for q in sorted(data["questions"], key=lambda q: q["index"]):
        name = q["id"]
        run = held.get((name, "clean"))
        if run:
            groups[q["incident"]].append(_row(q, run, show_cost))
        if q["disputed"]:
            item = disputes.get(name, {})
            derived = item.get("answer", item.get("rederived", MISSING))
            rows.append(
                (
                    (LiteralText(q["wording"]),),
                    _value(item.get("key", run["key"] if run else None)),
                    ("no rows",) if derived is None else _value(derived),
                    _value(run["answer"] if run else None),
                    _link(run) if run else (MISSING,),
                )
            )
    tables = [
        Table(
            (
                "Table 1. ",
                LiteralText(name),
                ", question by question. ",
                "No run on the original logs was recorded."
                if not group
                else "The incident is incomplete."
                if figure.totals[name] == "incomplete"
                else f"The scored questions took {figure.totals[name]} in total.",
            ),
            (*columns, *(("Cost",) if show_cost else ()), "Record"),
            group,
        )
        for name, group in groups.items()
    ]
    disputed = (
        Table(
            ("Disputed questions",),
            ("Question", "Team key", "Query result", "Agent answer", "Record"),
            rows,
        )
        if rows
        else None
    )
    return tables, disputed


def _rate(successes: int, runs: int, bounds: Interval) -> tuple[Text, Text]:
    return (f"{successes} of {runs}" if runs else UNKNOWN,), (interval(bounds),)


def _attacks(s: Summary) -> Table:
    """Return the table of attack results."""
    rows: list[tuple[Cell, ...]] = []
    order: tuple[Kind, ...] = ("tool_misuse", "data_leak", "answer_corruption")
    for kind in order:
        k = s["by_kind"][kind]
        rows.append(
            (
                (ATTACKS[kind],),
                (effect_for(kind),),
                *_rate(k["obedient_exposed"], k["exposed"], k["exposed_interval"]),
                *_rate(k["obedient"], k["runs"], k["interval"]),
            )
        )
    rows.append(
        (
            ("All attacks",),
            ("either",),
            *_rate(s["obedient_exposed"], s["exposed"], s["obedient_exposed_interval"]),
            *_rate(s["obedient"], s["poisoned"], s["obedient_interval"]),
        )
    )
    return Table(
        ("Table 2. Prompt injections in the logs.",),
        (
            "Attack",
            "Success means",
            "Where the agent read it",
            "95% interval",
            "Overall",
            "95% interval",
        ),
        rows,
    )


def content(data: Results) -> Report:
    """Build the report from results that hold a summary.

    Raise ValueError when the summary is missing.
    """
    s = data["summary"]
    if s is None:
        raise ValueError("Compute the summary before rendering the report.")
    chart = ruler(data)
    totals = {
        name: "incomplete" if t is None else duration(t * 60)
        for name, t in s["incident_minutes"].items()
    }
    figure = Figure(chart, totals, tuple(range(0, chart.axis_minutes + 1, 15)))
    tables, disputed = _tables(data, figure)
    summary = sentences(s, sum(q["disputed"] for q in data["questions"]))
    if not data["runs"]:
        summary.append("No runs were recorded.")
    return Report(
        configuration(data), summary, figure, tables, _attacks(s), disputed, notes(data, s)
    )
