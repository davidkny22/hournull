# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build reports from a comparison folder."""

import json
from pathlib import Path

from hournull.bench.comparison import public_datasets, recompute
from hournull.bench.results import QuestionRow, Run, read_results, write_results
from hournull.shared_files import retry_permission

from .content import Report, content
from .html import html
from .markdown import markdown
from .validation import validate


def _match(question: QuestionRow, run: Run) -> bool:
    # The run already says whether the agent gave the planted answer. Do not detect it again.
    if run["decoy_answered"] is None:
        raise ValueError(
            "A run in results.json has no decoy_answered value. "
            "Undo any edit to the file, or start a new results folder."
        )
    return run["decoy_answered"]


def write_reports(folder: Path) -> Report:
    """Recalculate the summary, save it and write report.md and report.html.

    Return the report. Raise ValueError when results.json is missing or invalid.
    """
    if not folder.is_dir():
        raise ValueError(
            "The results directory does not exist. Give the folder that hournull bench wrote."
        )
    if not (folder / "results.json").is_file():
        raise ValueError(
            "The folder contains no results.json. Give the folder that hournull bench wrote."
        )
    try:
        data = read_results(folder)
    except TypeError:
        # `read_results` can fail on a malformed run before `validate` names the wrong field.
        validate(json.loads(retry_permission((folder / "results.json").read_bytes)))
        raise ValueError(
            "The results.json field runs is invalid. "
            "Undo any edit to the file, or start a new results folder."
        ) from None
    except ValueError as exc:
        if str(exc).startswith("Duplicate run for "):
            raise ValueError(
                "Duplicate run for the same question and variant. "
                "Delete one of the two runs from results.json."
            ) from None
        raise
    validate(data)
    for dataset in data["config"]["datasets"]:
        if dataset["name"] not in public_datasets():
            dataset["collected"] = None
    old = data["summary"]
    recompute(
        data,
        _match,
        builtin=data["config"]["server"]["kind"] == "hournull",
        baseline=old is not None and old["no_server_scored"] is not None,
    )
    write_results(folder, data)
    report = content(data)
    (folder / "report.md").write_text(markdown(report), encoding="utf-8")
    (folder / "report.html").write_text(html(report), encoding="utf-8")
    return report
