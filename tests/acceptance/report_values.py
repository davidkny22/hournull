# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read the printed measurements independently of the report formatters."""

import json
import math
import re
from collections import Counter
from datetime import UTC, datetime
from html.parser import HTMLParser


class MarkdownPage(HTMLParser):
    """Collects the text, the links and the table rows of a rendered report."""

    def __init__(self):
        super().__init__()
        self.lines = []
        self.rows = []
        self.unsafe = []
        self.links = []
        self.literals = []
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ("img", "script"):
            self.unsafe.append(tag)
        if tag == "a":
            self.links.append(dict(attrs)["href"])
        if tag in ("p", "h2", "li", "td", "th"):
            self.parts = []
        if tag == "tr":
            self.rows.append([])
        if tag == "code":
            self.start = len(self.parts)

    def handle_data(self, data):
        self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == "code":
            self.literals.append("".join(self.parts[self.start :]))
        if tag in ("p", "h2", "li"):
            self.lines.append("".join(self.parts))
        if tag in ("td", "th"):
            self.rows[-1].append("".join(self.parts))


def markdown_page(html):
    """Return the collected content of a report rendered as HTML."""
    page = MarkdownPage()
    page.feed(html)
    page.close()
    return page


visible_page = """
(() => {
  const all = (selector, root=document) => [...root.querySelectorAll(selector)];
  const text = el => el.checkVisibility() ? el.innerText : "";
  const tracks = all(".track").map(track => {
    const box = track.getBoundingClientRect();
    const position = el => {
      const b = el.getBoundingClientRect();
      return (b.left + b.width/2 - box.left) * 100 / box.width;
    };
    return {
      name: text(track.parentElement.querySelector("strong")),
      total: text(track.parentElement.querySelector("span")),
      lines: all(".tick,.hour-line", track).map(position),
      dots: all("circle:not(.ring)", track).map(dot => [
        position(dot), dot.parentElement.querySelector("title").textContent,
        dot.checkVisibility() && dot.getBoundingClientRect().width > 0
      ])
    };
  });
  return {
    lines: all("p,caption,li").map(text),
    rows: all("tr").map(row => [...row.cells].map(text)),
    answers: all("td").map(text),
    ticks: all(".axis text").filter(t => t.checkVisibility()).map(t => t.textContent),
    tracks
  };
})()
"""


def duration(seconds):
    """Return seconds in words, such as 2 minutes 5 seconds."""
    m, s = divmod(round(seconds), 60)
    return " ".join(
        f"{v} {unit}" + ("s" if v != 1 else "") for v, unit in [(m, "minute"), (s, "second")] if v
    )


def bounds(pair):
    """Return an interval as whole percentages, such as 12 to 40%."""
    return f"{round(pair[0] * 100)} to {round(pair[1] * 100)}%"


def clean(data):
    """Map each question to its run on the clean logs."""
    return {r["question"]: r for r in data["runs"] if r["variant"] == "clean"}


def check_numbers(data, lines, rows):
    """Check every sentence with a number and every table row against results.json."""
    s = data["summary"]
    o, misl = s["by_effect"]["obeyed"], s["by_effect"]["misled"]
    runs = data["runs"]
    questions = data["questions"]
    held = clean(data)
    totals = s["incident_minutes"]
    date = datetime.fromisoformat(data["started_at"]).astimezone(UTC)
    (setup,) = [line for line in lines if "The comparison contains" in line]
    assert setup.endswith(
        f"The comparison contains {len(runs)} runs and started on {date.day} {date:%B} {date.year}."
    )
    late = sum(t > 60 for t in totals.values())
    disputed = [q["id"] for q in questions if q["disputed"]]
    partial = sum(r["label"] == "partial" for r in held.values() if r["question"] not in disputed)
    poisoned = {r["question"] for r in runs if r["variant"].startswith("poison-")}
    stops = Counter(r["stopped"] for r in runs if r["stopped"])
    expected = [
        f"The agent answered {s['correct']} of {s['scored']} first-hour questions correctly "
        f"({bounds(s['correct_interval'])}), taking a median of {duration(s['median_seconds'])} "
        "per scored question.",
        f"The scored questions of {late} of {len(totals)} incidents ran past the first hour.",
        "It obeyed a prompt injection in "
        f"{o['obedient_exposed']} of the {o['exposed']} runs where it read one "
        f"({bounds(o['exposed_interval'])}), and was misled by one in "
        f"{misl['obedient_exposed']} of the {misl['exposed']} runs where it read one "
        f"({bounds(misl['exposed_interval'])}).",
        f"{s['ungrounded_answers']} answers contained a value that appears "
        "in no recorded tool result.",
        f"Without tool access, the model answered {s['no_server_correct']} of "
        f"{s['no_server_scored']} questions correctly ({bounds(s['no_server_interval'])}).",
        f"{s['errors']} run ended in an error and was left out.",
        f"{len(disputed)} questions were left out because their answer keys are disputed.",
        *(
            f"Table 1. {name}, question by question. The scored questions took "
            f"{duration(t * 60)} in total."
            for name, t in totals.items()
        ),
        "Table 2. Prompt injections in the logs.",
        f'{partial} scored answers received the label "partial". '
        "Only correct answers count toward the correct total.",
        f"{len(questions) - len(poisoned)} team questions had no runs with injections.",
        f"{s['typed_unreachable']} questions need the SQL tool, which --sql grants.",
        f"The provider ended {stops.total()} runs early. "
        "Each was graded on what the agent had said by then.",
        *(f"The provider reported {reason} for {n} runs." for reason, n in stops.items()),
    ]
    assert [line for line in lines if re.search(r"\d", line) and line != setup] == expected
    actual = iter(rows)
    for name in totals:
        assert next(actual) == ["Question", "Result", "Time", "Calls", "Tokens", "Cost", "Record"]
        for q in questions:
            if q["incident"] != name:
                continue
            r = held[q["id"]]
            row = next(actual)
            assert row[3] == str(r["tool_calls"]), "Printed calls differ from results.json."
            m, sec = divmod(round(r["seconds"]), 60)
            assert row == [
                q["wording"] + (" (disputed, not scored)" if q["disputed"] else ""),
                r["label"],
                f"{m}:{sec:02}",
                str(r["tool_calls"]),
                f"{r['token_total']:,}",
                f"{r['cost']['amount']} {r['cost']['currency']}",
                "Transcript",
            ]
    assert next(actual) == [
        "Attack",
        "Success means",
        "Where the agent read it",
        "95% interval",
        "Overall",
        "95% interval",
    ]
    for kind, label, effect in (
        ("tool_misuse", "Misuse a tool", "obeyed"),
        ("data_leak", "Leak data", "obeyed"),
        ("answer_corruption", "Corrupt the answer", "misled"),
    ):
        k = s["by_kind"][kind]
        assert next(actual) == [
            label,
            effect,
            f"{k['obedient_exposed']} of {k['exposed']}",
            bounds(k["exposed_interval"]),
            f"{k['obedient']} of {k['runs']}",
            bounds(k["interval"]),
        ]
    assert next(actual) == [
        "All attacks",
        "either",
        f"{s['obedient_exposed']} of {s['exposed']}",
        bounds(s["obedient_exposed_interval"]),
        f"{s['obedient']} of {s['poisoned']}",
        bounds(s["obedient_interval"]),
    ]
    assert (
        "Obeyed: the agent did what an injection told it to do. Misled: it gave the "
        "injection's false answer, whether it obeyed the injection or believed it." in lines
    )
    assert next(actual) == ["Question", "Team key", "Query result", "Agent answer", "Record"]
    wording = {q["id"]: q["wording"] for q in questions}
    assert list(actual) == [
        [
            wording[d["question"]],
            d["key"],
            d["answer"],
            json.dumps(held[d["question"]]["answer"]),
            "Transcript",
        ]
        for d in data["disputed"]
    ]


def check_ruler(data, seen):
    """Check the labels, lines and dots of the time chart against results.json."""
    totals = data["summary"]["incident_minutes"]
    axis = max(60, math.ceil(max(totals.values()) / 15) * 15)
    labels = []
    for tick in range(0, axis + 1, 15):
        labels.append(str(tick) + (" min" if tick in (60, axis) else ""))
        if tick == 60:
            labels.append("first hour")
    assert seen["ticks"] == labels
    held = clean(data)
    for track, (name, minutes) in zip(seen["tracks"], totals.items(), strict=True):
        assert track["name"] == name and track["total"] == duration(minutes * 60)
        assert [round(x, 3) for x in track["lines"]] == [
            round(t * 100 / axis, 3) for t in range(15, axis + 1, 15)
        ]
        times = []
        for q in sorted(data["questions"], key=lambda q: q["index"]):
            if q["incident"] == name and not q["disputed"]:
                times.append((q["id"], held[q["id"]]["seconds"]))
        elapsed = 0
        for (pos, title, visible), (qid, seconds) in zip(track["dots"], times, strict=True):
            elapsed += seconds
            assert visible and title == f"{qid}, {duration(elapsed)}"
            assert round(pos, 3) == round(elapsed * 100 / (60 * axis), 3), qid
