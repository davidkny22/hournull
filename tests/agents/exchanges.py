# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Emit tool calls and notices in each CLI's event format."""

import json
import os
import sys


def call(emit, codex, uid, tool, args, content, failed=False, server="hournull"):
    """Print one tool call and its result as events."""
    if codex:
        base = dict(id=uid, type="mcp_tool_call", server=server, tool=tool, arguments=args)
        emit("item.started", item=dict(base, result=None, error=None, status="in_progress"))
        result = {"content": content, "structured_content": None} if content is not None else None
        emit(
            "item.completed",
            item=dict(
                base,
                result=result,
                error=None if result else {"message": "refused"},
                status="failed" if failed else "completed",
            ),
        )
    else:
        use = dict(
            type="tool_use",
            name="mcp__hournull__" + tool,
            id=uid,
            input=args,
            caller={"type": "direct"},
        )
        emit("assistant", message={"model": "sample", "role": "assistant", "content": [use]})
        reply = dict(type="tool_result", tool_use_id=uid, content=content, is_error=failed)
        emit("user", message={"role": "user", "content": [reply]})


def play(emit, codex, mode, resume):
    """Print the extra events of the chosen scenario."""
    if mode == "reuse":
        for tool, text, failed in (
            ("count_by", "first", False),
            ("count_by", "denied", True),
            ("describe_store", "last", False),
        ):
            call(emit, codex, "same", tool, {}, [{"type": "text", "text": text}], failed)
    if mode in {"audit", "noise"}:
        print("Warning from the runtime.", flush=True)
        call(
            emit,
            codex,
            "bad",
            "count_by",
            {"field": "beta"},
            [{"type": "text", "text": "No host named beta."}],
            True,
        )
        if codex:
            emit(
                "item.completed",
                item={"id": "w", "type": "error", "message": "Model metadata missing."},
            )
            emit("error", message="Reconnecting... 1/5 (unexpected status 503)")
            call(
                emit,
                True,
                "resource",
                "list_mcp_resources",
                {"server": "hournull"},
                [{"type": "text", "text": '{"resources":[]}'}],
            )
            call(emit, True, "failed", "count_by", {}, None, True)
        else:
            # Claude Code writes some messages itself, under this name.
            empty = [{"type": "text", "text": ""}]
            emit("assistant", message={"model": "<synthetic>", "content": empty})
    if mode == "missing-result" and not resume:
        if codex:
            emit(
                "item.started",
                item=dict(
                    id="open",
                    type="mcp_tool_call",
                    server="hournull",
                    tool="search_events",
                    arguments={},
                ),
            )
        else:
            emit(
                "assistant",
                message={
                    "content": [
                        dict(
                            type="tool_use",
                            id="open",
                            name="mcp__hournull__search_events",
                            input={},
                        )
                    ]
                },
            )
    if mode == "unlisted":
        call(emit, codex, "hidden", "unlisted", {}, [])
    if mode == "other-helper":
        call(emit, True, "other", "list_mcp_resources", {"server": "other"}, [], server="codex")
    if mode == "switch" and resume:
        if codex:
            emit(
                "item.completed",
                item={"type": "error", "message": "model rerouted: sample -> alternate (policy)"},
            )
        else:
            emit("assistant", message={"model": "alternate", "content": []})
    if mode == "diagnostic":
        scenario = json.loads(os.environ["DIAGNOSTIC"])
        if scenario.get("later") and not resume:
            return
        if scenario.get("tool"):
            call(emit, codex, "query", "describe_store", {}, [])
        text = scenario["text"]
        if codex:
            emit("turn.failed", error={"message": text})
        else:
            if category := scenario.get("category"):
                emit("assistant", message={"content": [], "stop_details": {"category": category}})
            if scenario.get("outage"):
                emit("assistant", error="overloaded", message={"content": []})
            emit(
                "result",
                is_error=scenario.get("error", True),
                result=text,
                stop_reason=scenario.get("stop"),
            )
        sys.exit()
    if mode == "stop":
        if codex:
            emit("error", message="Reconnecting... 1/5 (unexpected status 503)")
            emit("turn.failed", error={"message": "unexpected status 400 Bad Request"})
        else:
            emit(
                "result",
                is_error=True,
                result="API Error: the response exceeded the output token maximum.",
            )
        sys.exit(1)
