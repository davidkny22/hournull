# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Put the runs of a comparison in order and choose the attacks for each question."""

from .questions import Question
from .results import KINDS, Pair


def schedule(
    questions: tuple[Question, ...], profile: str, loaded: str | None, baseline: bool, shared: bool
) -> list[list[Pair]]:
    """Return the question and variant pairs to run, grouped by conversation.

    `loaded` limits runs on logs to one variant. The standard profile rotates attacks
    by question index. Eligible questions get one attack in standard and all in full.
    """
    incidents: dict[str, list[tuple[int, Question]]] = {}
    for index, q in enumerate(sorted(questions, key=lambda q: q.id)):
        incidents.setdefault(q.incident, []).append((index, q))
    groups: list[list[Pair]] = []
    for incident in incidents.values():
        if loaded in (None, "clean"):
            clean = [(q.id, "clean") for _, q in incident]
            groups.extend([clean] if shared else [[pair] for pair in clean])
        if profile != "quick":
            for index, q in incident:
                if q.eligible:
                    kinds = KINDS if profile == "full" else (KINDS[index % len(KINDS)],)
                    for kind in kinds:
                        variant = "poison-" + kind
                        if loaded in (None, variant):
                            groups.append([(q.id, variant)])
        if baseline:
            groups.extend([(q.id, "no-server")] for _, q in incident)
    return groups
