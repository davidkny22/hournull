# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read the final answer separately from the agent's explanation."""

import json
import re
from dataclasses import dataclass

from hournull.values import Value, normalize

_OPEN = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*answer[ \t]*\r?$", re.MULTILINE)
_CLOSE = re.compile(r"(?:^|(?<=\}))[ \t]*(`{3,}|~{3,})[ \t]*\r?$", re.MULTILINE)


@dataclass(frozen=True)
class Answer:
    """A parsed answer block, or the reason why it is not valid."""

    block: dict[str, object] | None
    explanation: str | None
    normalized: Value | None
    reason: str | None = None


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("The answer has duplicate fields.")
    return result


def answer_block(message: str) -> tuple[object, str | None, str | None]:
    """Return the parsed last answer block, the surrounding text and an error.

    The error is None when the block contains JSON with unique field names.
    """
    start = None
    for opening in _OPEN.finditer(message):
        start = opening
    if start is None:
        return None, message or None, "The answer block is missing."
    end = after = len(message)
    for closing in _CLOSE.finditer(message, start.end()):
        if closing[1].startswith(start[1]):
            end, after = closing.span()
            break
    explanation = (message[: start.start()] + message[after:]).strip() or None
    try:
        block = json.loads(message[start.end() : end], object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None, explanation, "The answer must be valid JSON with unique fields."
    return block, explanation, None


def parse_answer(message: str, answer_type: str) -> Answer:
    """Return the final answer of a message, checked against the question's answer type.

    Nothing is raised for an invalid answer. The `reason` of the result says what is wrong.
    """
    block, explanation, reason = answer_block(message)
    if reason:
        return Answer(None, explanation, None, reason)
    if block == {"type": "unanswerable"}:
        return Answer({"type": "unanswerable"}, explanation, "unanswerable")
    if not isinstance(block, dict) or block.keys() != {"type", "value"}:
        return Answer(None, explanation, None, "The answer needs exactly type and value.")
    if block["type"] != answer_type:
        return Answer(None, explanation, None, "The answer type does not match the question.")
    try:
        value = normalize(answer_type, block["value"])
    except ValueError as exc:
        return Answer(None, explanation, None, str(exc))
    return Answer(block, explanation, value)
