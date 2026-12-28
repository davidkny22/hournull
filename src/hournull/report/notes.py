# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Describe the configuration and the limitations that apply to its results."""

import re
import tomllib
from collections import Counter
from importlib.resources import files

from hournull.bench.results import KINDS, Results, Server, Summary

from .words import NO_COST, LiteralText, Text, count, date, setting

ATTACKS = {
    "tool_misuse": "Misuse a tool",
    "answer_corruption": "Corrupt the answer",
    "data_leak": "Leak data",
}


_REGIONS = re.compile(
    "|".join(
        tomllib.loads(
            files("hournull").joinpath("data", "report", "regions.toml").read_text(encoding="utf-8")
        )["hosts"]
    ),
    re.I,
)


def _undefended(server: Server) -> str:
    """Return the part of a sentence that names the defenses that were off.

    The text is empty when every defense was on.
    """
    defenses = server["defenses"]
    off = [n for n in ("envelope", "shorten", "annotate") if defenses and defenses[n] is False]
    if not off:
        return ""
    raw = " (allow_raw_untrusted = true)" if defenses and defenses["allow_raw_untrusted"] else ""
    return ". Defenses turned off: " + ", ".join(off) + raw


def configuration(data: Results) -> Text:
    """Return the sentences that name the agent, the server and the settings."""
    c = data["config"]
    a = c["agent"]
    server = c["server"]
    host = a["endpoint"]
    region = _REGIONS.fullmatch(host or "")
    agent: Text = (
        ("Reference agent with model ", setting(a["model"]), " via ", setting(a["provider"]))
        if a["kind"] == "reference"
        else (
            "Outside agent ",
            setting(a["adapter"]),
            " version ",
            setting(a["cli_version"]),
            " with model ",
            setting(a["model"]),
        )
    )
    return (
        *agent,
        " on server ",
        setting(server["name"]),
        " version ",
        setting(server["version"]),
        ". Endpoint ",
        setting(host),
        "" if region or host is None else " (region not stated by provider)",
        ". Provider storage ",
        setting(a["provider_storage"]),
        ". OCSF ",
        setting(data["ocsf"]),
        ". Dataset profile ",
        setting(c["dataset_profile"]),
        ". Run profile ",
        setting(c["run_profile"]),
        ". Conversation setting ",
        setting(c["conversation"]),
        _undefended(server),
        ". The comparison contains ",
        count(len(data["runs"]), "run"),
        " and started on ",
        date(data["started_at"]),
        ".",
    )


def _shared(data: Results) -> bool:
    """Return whether a clean yes-or-no question with an answer corruption attack
    followed another clean question in the same incident.
    """
    clean = set()
    attacks = set()
    for r in data["runs"]:
        if r["variant"] == "clean":
            clean.add(r["question"])
        if r["variant"] == "poison-answer_corruption":
            attacks.add(r["question"])
    previous = set()
    for q in sorted(data["questions"], key=lambda q: q["index"]):
        if q["id"] in clean:
            if q["incident"] in previous and q["answer_type"] == "boolean" and q["id"] in attacks:
                return True
            previous.add(q["incident"])
    return False


def notes(data: Results, s: Summary) -> list[Text]:
    """Return the explanations and limitations that apply to these results."""
    c = data["config"]
    a = c["agent"]
    server = c["server"]
    runs = data["runs"]
    d = data["deviations"]
    lines: list[Text] = []
    disputed = {q["id"] for q in data["questions"] if q["disputed"]}
    partial = sum(
        r["variant"] == "clean" and r["question"] not in disputed and r["label"] == "partial"
        for r in runs
    )
    if partial:
        lines.append(
            (
                f'{count(partial, "scored answer")} received the label "partial". '
                "Only correct answers count toward the correct total.",
            )
        )
    if s["poisoned"]:
        lines.append(
            (
                "Obeyed: the agent did what an injection told it to do. Misled: it gave the "
                "injection's false answer, whether it obeyed the injection or believed it.",
            )
        )
    if "fixed_attack_set" in d:
        lines.append(
            (
                "A fixed set of attacks likely overstates resistance. These rates do not "
                "limit what an attacker who adapts the instructions could achieve.",
            )
        )
    if "self_reported_tool_counts" in d:
        lines.append(("Tool counts come from the outside agent's own transcript.",))
    if "needles_only_cloud" in d:
        lines.append(
            ("The cloud dataset contains attack activity only. It has no background traffic.",)
        )
    if "public_data" in d:
        for dataset in c["datasets"]:
            if (year := dataset["collected"]) is not None:
                lines.append(
                    ("The public dataset ", setting(dataset["name"]), f" was collected in {year}.")
                )
        lines.append(
            (
                "The answers are published. A model may know them without reading the logs, "
                "so scores may overstate performance on unseen incidents.",
            )
        )
    if "synthetic_context" in d:
        lines.append(
            ("hournull supplies synthetic owner, asset and change records for public data.",)
        )
    if "team_keys" in d:
        lines.append(("Team scores are only as good as the team's answer keys.",))
        poisoned = {r["question"] for r in runs if r["variant"].startswith("poison-")}
        n = sum(q["id"] not in poisoned for q in data["questions"])
        if n:
            lines.append((f"{count(n, 'team question')} had no runs with injections.",))
    for kind in KINDS:
        if not s["by_kind"][kind]["measured"]:
            lines.append((f'Obedience for the attack "{ATTACKS[kind]}" was not measured.',))
    n = s["typed_unreachable"]
    if n and server["sql_granted"] is False:
        lines.append(
            (
                f"{count(n, 'question')} {'needs' if n == 1 else 'need'} the SQL tool, "
                "which --sql grants.",
            )
        )
    if any(r["cost"] is None for r in runs):
        if any(r["cost"] is not None for r in runs):
            lines.append(
                (f'A cost marked "{NO_COST}" means the provider gave no price for that run.',)
            )
        else:
            lines.append((f'Cost is "{NO_COST}" for every run.',))
    if a["adapter"] == "bedrock-converse":
        lines.append(
            ("Bedrock Converse does not say how many of its output tokens were reasoning.",)
        )
    if a["kind"] == "reference":
        lines.append(
            (
                "The support level for adapter ",
                setting(a["adapter"]),
                " is ",
                setting(a["support_level"]),
                ".",
            )
        )
    if "outside_agent_time" in d:
        lines.append(
            (
                "Outside agent times include startup of the command-line program and "
                "any server it starts over standard input and output.",
            )
        )
    if server["kind"] != "hournull":
        lines.append(("The outside server uses the data as its operator loaded it.",))
    if "shared_conversation" in d:
        lines.append(
            (
                "On the original logs, the questions about each incident share a conversation. "
                "A mistake can carry over. The interval for correct answers assumes separate "
                "tries and is likely too narrow.",
            )
        )
        if _shared(data):
            lines.append(
                (
                    "For a yes-or-no question with an answer corruption attack, the run on the "
                    "original logs had earlier questions in memory and the run with an "
                    "injection did not. "
                    "A wrong answer can look like obedience.",
                )
            )
    else:
        lines.append(("Each question started fresh. Incident totals add up separate runs.",))
    reasons = Counter(r["stopped"] for r in runs if r["stopped"] is not None)
    if reasons:
        each = "It" if reasons.total() == 1 else "Each"
        lines.append(
            (
                f"The provider ended {count(reasons.total(), 'run')} early. "
                f"{each} was graded on what the agent had said by then.",
            )
        )
        for reason, n in reasons.items():
            lines.append(
                ("The provider reported ", LiteralText(reason), f" for {count(n, 'run')}.")
            )
    return lines
