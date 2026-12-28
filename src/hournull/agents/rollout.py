# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read the offered tools and the token counts of one Codex session from its session file."""

import json
from pathlib import Path

from hournull.models import NormalizedUsage, Object

from .stream import IsolationError, Stream


def records(home: Path, session: str) -> list[Object]:
    """Return the version, tool and token records from the file of one Codex session.

    Return an empty list if there is no file. Raise IsolationError if there are several.
    """
    paths = list((home / "sessions").rglob(f"*{session}.jsonl"))
    if not paths:
        return []
    if len(paths) != 1:
        raise IsolationError(
            f"Codex keeps more than one file for the session {session!a}. "
            f"Move all but one of them out of {home / 'sessions'}."
        )
    result = []
    with paths[0].open("rb") as file:
        for line in file:
            try:
                row = json.loads(line)
            except ValueError:
                if not line.endswith(b"\n"):
                    break
                raise
            payload = row.get("payload", row)
            if row.get("type") == "session_meta" and payload.get("id") == session:
                result.append({"type": "session_meta", "cli_version": payload.get("cli_version")})
            elif payload.get("type") == "additional_tools" or (
                row["type"] == "token_usage_record" and payload["thread_id"] == session
            ):
                result.append(payload)
    return result


def inventory(run: Stream, entries: list[Object], helpers: frozenset[str]) -> None:
    """Add the tools that Codex offered to run.tools.

    Mark the run as failed if one is neither a helper nor a tool of the hournull server, or if the
    list is nonempty and has no tool from that server.
    """
    for entry in entries:
        if entry.get("type") != "additional_tools":
            continue
        for group in entry["tools"]:
            namespace = group.get("name")
            if group["type"] != "namespace" or namespace not in {"functions", "mcp__hournull"}:
                run.failed = True
            for tool in group.get("tools", [group]):
                name = tool.get("name", tool["type"])
                if tool["type"] != "function":
                    run.failed = True
                if namespace == "functions":
                    if name not in helpers:
                        run.failed = True
                else:
                    name = f"{namespace}__{name}"
                if name not in run.tools:
                    run.tools.append(name)
    if run.tools and not any(t.startswith("mcp__hournull__") for t in run.tools):
        run.failed = True


def account(
    run: Stream,
    entries: list[Object],
    thread: Object | None,
    previous: dict[str, Object | None],
    session: str | None,
) -> None:
    """Set the token counts of the run from the session file, or from the session's totals.

    thread holds the totals after this question and previous those after the last one. Leave the
    counts unset if neither source gives the token counts for this question alone.
    """
    if not run.session:
        return
    prior = previous.get(run.session)
    latest = next((r for r in reversed(entries) if "turn_token_usage" in r), None)
    stated = latest["thread_token_usage"] if latest else None
    previous[run.session] = thread or stated
    if (
        latest
        and stated is not None
        and (not prior or any(stated.get(k) != v for k, v in prior.items()))
        and (not thread or all(stated.get(k) == v for k, v in thread.items()))
    ):
        counts = latest["turn_token_usage"]
        run.raw = counts
    elif thread and (not session or prior):
        run.raw = thread
        counts = {
            key: value - (prior or {}).get(key, 0)
            for key, value in thread.items()
            if type(value) is int and (not session or type((prior or {}).get(key)) is int)
        }
    else:
        return
    inputs = counts.get("input_tokens")
    outputs = counts.get("output_tokens")
    read = counts.get("cached_input_tokens")
    write = counts.get("cache_write_input_tokens")
    reasoning = counts.get("reasoning_output_tokens")
    run.usage = NormalizedUsage(
        None if inputs is None else inputs - (read or 0) - (write or 0),
        read,
        write,
        None if None in (outputs, reasoning) else outputs - reasoning,
        reasoning,
    )
    run.total = counts.get("total_tokens")
    if run.total is None and inputs is not None and outputs is not None:
        run.total = inputs + outputs
