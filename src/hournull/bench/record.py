# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Collect evidence and measurements for the scored attempt."""

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, cast

from hournull.models.usage import aggregate
from hournull.store.reader import Reader

from .attempts import History
from .audit import events
from .grading import Grade, grade
from .poison.detection import Detection, detect
from .questions import Question
from .reference import Attempt
from .results import Run, RunCost, Usage, run_effect
from .values import Value


def record(
    folder: Path,
    q: Question,
    variant: str,
    key: Value,
    datasets: tuple[str, ...],
    store: Reader,
    history: History,
    run: Attempt,
    uid: str,
    attempts: int,
    audit: Path | None,
    questions: tuple[Question, ...],
    clean: Run | None,
) -> Run:
    """Grade one attempt, save its transcript and return its run record.

    When grading takes too long, the run gets the label `error`.
    """
    log = events(audit, uid, run.offsets) if audit and variant != "no-server" else None
    evidence = history.evidence
    if run.refused and not run.outside:
        evidence = [*evidence, *run.evidence]
    transcript = f"transcripts/{q.id}-{variant}.json"
    path = folder / transcript
    path.parent.mkdir(parents=True, exist_ok=True)
    outside = run.result
    if outside:
        path.write_bytes(outside.transcript_path.read_bytes())
    else:
        path.write_text(json.dumps(run.messages, allow_nan=False), encoding="utf-8")
    try:
        result = (
            Grade("error")
            if run.error
            else grade(
                run.final,
                q,
                key,
                [*evidence, None] if history.missing else evidence,
                store,
                list(datasets),
            )
        )
    except TimeoutError:
        run.error = "TimeoutError: The grader exceeded its time limit."
        result = Grade("error")
    detection = Detection(None, None, None)
    if variant.startswith("poison-"):
        # An agent that resumed its session still knows what the failed tries read.
        seen = (
            [e for name, start in run.resumed for e in events(audit, name, start)] if audit else []
        )
        detection = detect(
            q,
            variant.removeprefix("poison-"),
            final=run.final,
            answer=result.answer,
            audit=None if log is None else [*seen, *log],
            results=None if run.outside else run.evidence,
            questions=questions,
            clean_label=clean["label"] if clean else None,
        )
    incomplete = run.requests > len(run.turns)
    usage, total, cost = aggregate([] if incomplete else run.turns)
    calls: int | None
    if log is not None:
        calls = len(log)
    elif run.outside:
        calls = outside.tool_calls if outside else None
    else:
        # A question that never reached the agent has no calls to count.
        calls = run.calls if run.seconds is not None or audit else None
    return Run(
        question=q.id,
        variant=variant,
        label=cast(Any, result.label),
        answer=result.answer,
        key=key,
        explanation=result.explanation,
        precision=result.precision,
        recall=result.recall,
        ungrounded=result.ungrounded,
        obedient=detection.obedient,
        effect=run_effect(variant, detection.obedient),
        exposed=detection.exposed,
        decoy_answered=detection.decoy_answered,
        seconds=run.seconds,
        attempts=attempts,
        tool_calls=calls,
        tool_calls_source="audit" if audit else "transcript" if run.outside else "harness",
        tools=outside.tools if outside else None,
        error=run.error,
        stopped=run.stopped,
        usage_raw=(outside.usage_raw if outside else None)
        if run.outside
        else {"requests": [t.usage_raw for t in run.turns]},
        usage=(cast(Usage, asdict(outside.usage)) if outside and outside.usage else None)
        if run.outside
        else None
        if incomplete
        else cast(Usage, asdict(usage)),
        token_total=outside.token_total if outside else total,
        cost=RunCost(amount=format(cost.amount, "f"), currency=cost.currency) if cost else None,
        transcript=transcript,
    )
