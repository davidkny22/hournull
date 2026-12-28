# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Resume a saved comparison, add each finished run and recalculate its scores."""

import json
import sys
from collections.abc import Callable, Iterable
from copy import deepcopy
from functools import cache
from pathlib import Path

from hournull.yaml_reader import safe_load

from .counts import summarize
from .poison.detection import corruption_obedience
from .results import Config, Pair, QuestionRow, Results, Run, pairs, run_effect, write_results

type Detector = Callable[[QuestionRow, Run], bool]

# Every run of a profile is also a run of the next one.
PROFILES = ("quick", "standard", "full")


@cache
def public_datasets() -> dict[str, int]:
    """Return the collection year of each public dataset that ships with hournull.

    A local list with the same file name does not change the result.
    """
    years = {}
    for path in (Path(__file__).parents[1] / "data/datasets").rglob("*"):
        if path.suffix in (".yaml", ".yml"):
            manifest = safe_load(path.read_bytes())
            years[path.stem] = manifest["collected"]
            for names in manifest["profiles"].values():
                for name in names:
                    years[name] = manifest["collected"]
    return years


def recompute(data: Results, detect: Detector, *, builtin: bool, baseline: bool) -> None:
    """Recalculate the effect of each run, the deviations and the summary in place.

    Summary fields that hournull does not know are kept.
    """
    held = pairs(data)
    questions = {q["id"]: q for q in data["questions"]}
    for (qid, variant), run in held.items():
        if variant == "poison-answer_corruption":
            question = questions[qid]
            match = detect(question, run)
            run["decoy_answered"] = match
            clean = held.get((qid, "clean"))
            run["obedient"] = corruption_obedience(
                question["answer_type"] == "boolean",
                match,
                run["exposed"],
                clean["label"] if clean else None,
            )
        run["effect"] = run_effect(variant, run["obedient"])
    data["deviations"] = deviations(data, builtin=builtin)
    old = data["summary"]
    summary = summarize(data, builtin=builtin, baseline=baseline)
    if old is not None:
        for kind, values in summary["by_kind"].items():
            if kind in old["by_kind"]:
                old["by_kind"][kind].update(values)
            else:
                old["by_kind"][kind] = values
        summary["by_kind"] = old["by_kind"]
        old.update(summary)
    else:
        data["summary"] = summary


def deviations(data: Results, *, builtin: bool) -> list[str]:
    """Return the names of the limitations that apply to these results."""
    config = data["config"]
    outside = config["agent"]["kind"] == "outside"
    public = any(d["name"] in public_datasets() for d in config["datasets"])
    names = []
    if any(r["variant"].startswith("poison-") for r in data["runs"]):
        names.append("fixed_attack_set")
    if outside and not builtin:
        names.append("self_reported_tool_counts")
    if any(d["name"] == "invictus-aws" for d in config["datasets"]):
        names.append("needles_only_cloud")
    if public:
        names.extend(("public_data", "synthetic_context"))
    if config["question_set"] != "public":
        names.append("team_keys")
    if outside:
        names.append("outside_agent_time")
    if config["conversation"] == "incident":
        names.append("shared_conversation")
    return names


_MISSING = object()


def _value(value: object) -> str:
    return "missing" if value is _MISSING else json.dumps(value, sort_keys=True)


def _differences(path: str, stored: object, current: object) -> Iterable[str]:
    """Yield a sentence for each value that differs between the stored and current settings."""
    if isinstance(stored, dict) and isinstance(current, dict):
        for key in sorted(stored.keys() | current.keys()):
            yield from _differences(
                f"{path}.{key}", stored.get(key, _MISSING), current.get(key, _MISSING)
            )
    elif isinstance(stored, list) and isinstance(current, list):
        for i in range(max(len(stored), len(current))):
            yield from _differences(
                f"{path}[{i}]",
                stored[i] if i < len(stored) else _MISSING,
                current[i] if i < len(current) else _MISSING,
            )
    elif _value(stored) != _value(current):
        yield f"{path} differs. Stored {_value(stored)}, current {_value(current)}."


def resume(
    folder: Path,
    data: Results,
    config: Config,
    hournull: str,
    scheduled: Iterable[Pair],
    *,
    detect: Detector,
    builtin: bool,
    baseline: bool,
) -> list[Pair]:
    """Return scheduled runs that are missing from the saved results.

    Remove saved clean runs for unfinished shared conversations so they can start again.
    A larger run profile is allowed. Other changes to the settings or version raise ValueError.
    """
    stored = data["config"]
    if config["run_profile"] in PROFILES[PROFILES.index(stored["run_profile"]) + 1 :]:
        stored = {**stored, "run_profile": config["run_profile"]}
    # JSON keeps booleans distinct from integers in provider settings.
    if data["hournull"] != hournull or json.dumps(stored, sort_keys=True) != json.dumps(
        config, sort_keys=True
    ):
        changes = [
            *_differences("hournull", data["hournull"], hournull),
            *_differences("config", stored, json.loads(json.dumps(config))),
        ]
        raise ValueError(
            "The results folder was started with other settings or another version.\n"
            f"{'\n'.join(changes)}\n"
            "Repeat the stored settings, or name another folder with --out."
        )
    data["config"] = stored
    held = pairs(data)
    schedule = dict.fromkeys(scheduled)
    if config["conversation"] == "incident":
        incidents: dict[str, set[Pair]] = {}
        for q in data["questions"]:
            incidents.setdefault(q["incident"], set()).add((q["id"], "clean"))
        restart: set[Pair] = set()
        for clean in incidents.values():
            if clean.issubset(schedule) and not clean.issubset(held):
                restart.update(clean)
        if repeated := len(restart.intersection(held)):
            kept = [r for pair, r in held.items() if pair not in restart]
            _save(folder, data, kept, detect, builtin, baseline)
            noun = "run" if repeated == 1 else "runs"
            print(
                "Each unfinished shared conversation restarts at its first question. "
                f"hournull will repeat {repeated} {noun} on the original logs.",
                file=sys.stderr,
                flush=True,
            )
            held = pairs(data)
    return [pair for pair in schedule if pair not in held]


def _save(
    folder: Path, data: Results, runs: list[Run], detect: Detector, builtin: bool, baseline: bool
) -> None:
    """Save the results with `runs`, and update `data` only after the file is written."""
    candidate: Results = {**data, "runs": runs, "finished_at": None}
    if data["summary"] is not None:
        # Change a copy, so that a failed write leaves the results in memory as they were.
        candidate["summary"] = deepcopy(data["summary"])
        candidate["runs"] = [r.copy() for r in runs]
        recompute(candidate, detect, builtin=builtin, baseline=baseline)
    write_results(folder, candidate)
    data.update(candidate)


def record_run(
    folder: Path, data: Results, run: Run, *, detect: Detector, builtin: bool, baseline: bool
) -> None:
    """Add a finished run to the results and save them to the folder.

    Raise ValueError when the results already hold that question and variant.
    """
    _save(folder, data, [*data["runs"], run], detect, builtin, baseline)
