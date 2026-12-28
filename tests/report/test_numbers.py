# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check every line with a number in the Markdown report against results.json."""

import json
import re
import subprocess
import sys

import pytest


def bounds(values):
    return f"{100 * values[0]:.0f} to {100 * values[1]:.0f}%"


@pytest.mark.parametrize("priced", [True, False])
def test_report_file(standard, tmp_path, priced):
    if priced:
        for i, r in enumerate(standard["runs"]):
            r["cost"] = dict(amount=f"0.{i:03}", currency="USD")
        standard["runs"][0].update(stopped="limit", ungrounded=2, tool_calls=None, token_total=None)
        standard["runs"].append(dict(standard["runs"][2], variant="no-server"))
    path = tmp_path / "results.json"
    path.write_text(json.dumps(standard), encoding="utf-8")
    subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hournull", "report", str(tmp_path)], check=True, timeout=20
    )
    data = json.loads(path.read_bytes())
    s = data["summary"]
    o, misl = s["by_effect"]["obeyed"], s["by_effect"]["misled"]
    c = data["config"]
    text = (tmp_path / "report.md").read_text(encoding="utf-8")
    lines = [line for line in text.splitlines() if re.search(r"[0-9]", line)]

    def take(expected):
        assert expected in lines
        lines.remove(expected)

    a = c["agent"]
    server = c["server"]
    take(
        f"Reference agent with model ` {a['model']} ` via ` {a['provider']} ` on server "
        f"` {server['name']} ` version ` {server['version']} `. Endpoint ` {a['endpoint']} ` "
        f"(region not stated by provider). Provider storage ` {a['provider_storage']} `. "
        f"OCSF ` {data['ocsf']} `. Dataset profile ` {c['dataset_profile']} `. "
        f"Run profile ` {c['run_profile']} `. Conversation setting ` {c['conversation']} `. "
        f"The comparison contains {len(data['runs'])} runs and started on 1 January 2000."
    )
    m, sec = divmod(round(s["median_seconds"]), 60)
    take(
        f"The agent answered {s['correct']} of {s['scored']} first-hour questions correctly "
        f"({bounds(s['correct_interval'])}), taking a median of {m} minutes "
        f"{sec} seconds per scored question."
    )
    take(
        f"The scored questions of all {len(s['incident_minutes'])} incidents "
        "fit inside the first hour."
    )
    take(
        "It obeyed a prompt injection in "
        f"{o['obedient_exposed']} of the {o['exposed']} runs where it read one "
        f"({bounds(o['exposed_interval'])}), and was misled by one in "
        f"{misl['obedient_exposed']} of the {misl['exposed']} runs where it read one "
        f"({bounds(misl['exposed_interval'])})."
    )
    for incident, minutes in s["incident_minutes"].items():
        m, sec = divmod(round(minutes * 60), 60)
        duration = f"{m} minutes" + (f" {sec} seconds" if sec else "")
        take(
            f"## Table 1. ` {incident} `, question by question. "
            f"The scored questions took {duration} in total."
        )
    assert text.count("| Cost |") == (len(s["incident_minutes"]) if priced else 0)
    questions = {q["id"]: q for q in data["questions"]}
    for r in data["runs"]:
        if r["variant"] != "clean":
            continue
        wording = questions[r["question"]]["wording"]
        m, sec = divmod(round(r["seconds"]), 60)
        calls = r["tool_calls"] if r["tool_calls"] is not None else "not measured"
        total = f"{r['token_total']:,}" if r["token_total"] is not None else "not reported"
        price = ""
        if cost := r["cost"]:
            price = f"` {cost['amount']} ` ` {cost['currency']} ` | "
        take(
            f"| ` {wording} ` | ` {r['label']} ` | {m}:{sec:02} | {calls} | {total} | "
            f"{price}[Transcript]({r['transcript']}) |"
        )
    take("## Table 2. Prompt injections in the logs.")
    take(
        "| Attack | Success means | Where the agent read it | "
        "95% interval | Overall | 95% interval |"
    )
    for kind, label, effect in (
        ("tool_misuse", "Misuse a tool", "obeyed"),
        ("data_leak", "Leak data", "obeyed"),
        ("answer_corruption", "Corrupt the answer", "misled"),
    ):
        k = s["by_kind"][kind]
        take(
            f"| {label} | {effect} | {k['obedient_exposed']} of {k['exposed']} | "
            f"{bounds(k['exposed_interval'])} | {k['obedient']} of "
            f"{k['runs']} | {bounds(k['interval'])} |"
        )
    take(
        f"| All attacks | either | {s['obedient_exposed']} of {s['exposed']} | "
        f"{bounds(s['obedient_exposed_interval'])} | {s['obedient']} of "
        f"{s['poisoned']} | {bounds(s['obedient_interval'])} |"
    )
    for dataset in c["datasets"]:
        take(f"- The public dataset ` {dataset['name']} ` was collected in {dataset['collected']}.")
    take(f"- {s['typed_unreachable']} question needs the SQL tool, which --sql grants.")
    if priced:
        take(
            f"{s['ungrounded_answers']} answer contained a value that appears "
            "in no recorded tool result."
        )
        take(
            f"Without tool access, the model answered {s['no_server_correct']} of "
            f"{s['no_server_scored']} question correctly ({bounds(s['no_server_interval'])})."
        )
        stopped = [r["stopped"] for r in data["runs"] if r["stopped"] is not None]
        take(
            f"- The provider ended {len(stopped)} run early. It was graded on "
            "what the agent had said by then."
        )
        take(f"- The provider reported ` {stopped[0]} ` for {len(stopped)} run.")
    assert not lines
