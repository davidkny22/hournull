# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""List the tools of a scope and run their calls."""

import logging
from concurrent.futures import Future
from dataclasses import replace
from threading import Event, Thread, stack_size
from time import monotonic

from hournull.config.schema import Scope
from hournull.store.contract import ReadHandle, Row
from hournull.store.open_fields import parent
from hournull.store.reader import call_deadline

from . import budget, sql_tool
from .parameters import MODELS
from .results import item, prepare, size
from .validation import ParameterError, Refusal, RefusedResult, check_names, parse

logger = logging.getLogger(__name__)
# Windows gives a thread 1 MB. A long chain of SQL operators or CTEs overflows it, which ends the
# whole process.
stack_size(16 * 1024 * 1024)


def _omit_titles(schema: Row) -> None:
    # Property names already identify the parameters in the tool list.
    schema.pop("title", None)
    for group in ("properties", "$defs"):
        for child in schema.get(group, {}).values():
            _omit_titles(child)


def list_tools(scope: Scope, capabilities: frozenset[str] = frozenset()) -> list[Row]:
    """Return the MCP descriptions of the tools that the scope may use."""
    tools = []
    for name, model in MODELS.items():
        schema = model.json_schema()
        _omit_titles(schema)
        tool: Row = {"name": name, "description": schema.pop("description"), "inputSchema": schema}
        if name == "read_untrusted":
            tool["description"] += (
                " Read unmapped in slices to get its full JSON text."
                " $untrusted without shortened holds the whole text."
            )
        if scope.raise_claude_code_limit:
            tool["_meta"] = {"anthropic/maxResultSizeChars": scope.max_bytes}
        tools.append(tool)
    if sql_tool.offered(scope, capabilities):
        tools.append(sql_tool.descriptor(scope))
    return tools


def call_tool(
    reader: ReadHandle,
    scope: Scope,
    name: str,
    arguments: Row,
    *,
    capabilities: frozenset[str] = frozenset(),
    admitted: float | None = None,
    cancelled: Event | None = None,
) -> Row:
    """Run a tool and return its result, or its error, as one MCP text item.

    `admitted` is the time.monotonic() value at which the call arrived, or None for now. The limit
    max_seconds counts from it. Setting `cancelled` stops the work.
    """
    deadline = (monotonic() if admitted is None else admitted) + scope.max_seconds
    timeout = item({"code": "error", "reason": "time budget", "rows": []})
    if cancelled is not None and cancelled.is_set():
        return item({"code": "error", "reason": "The call was cancelled.", "rows": []})
    if monotonic() >= deadline:
        return timeout
    # Opening the store can use up the time before the query has a time limit of its own.
    # Limit the caller's wait here as well.
    pending: Future[Row] = Future()

    def run() -> None:
        token = call_deadline.set(deadline)
        cancellation = budget.cancelled.set(cancelled)
        try:
            pending.set_result(
                _execute(reader, scope, name, arguments, deadline, timeout, capabilities)
            )
        except BaseException as exc:
            pending.set_exception(exc)
        finally:
            call_deadline.reset(token)
            budget.cancelled.reset(cancellation)

    Thread(target=run, daemon=True).start()
    try:
        return pending.result(timeout=max(0, deadline - monotonic()))
    except TimeoutError:
        return timeout


def _execute(
    reader: ReadHandle,
    scope: Scope,
    name: str,
    arguments: Row,
    deadline: float,
    timeout: Row,
    capabilities: frozenset[str],
) -> Row:
    """Run a tool call and turn every error into an MCP text item."""
    try:
        budget.check()
        if name == "sql":
            response = sql_tool.execute(reader, scope, capabilities, arguments, deadline)
            return timeout if monotonic() >= deadline else response
        query = parse(name, arguments)
        if query.classes or query.datasets or query.fields or query.tool == "read_untrusted":
            # Arbitrary keys are selectable but never appear in discovery.
            paths = (query.field,) if query.tool == "read_untrusted" else query.fields or ()
            schema = reader.schema(scope)
            fields = {cls: dict(group) for cls, group in schema.fields.items()}
            for path in paths:
                budget.check()
                normalized = ".".join("0" if p.isdecimal() else p for p in path.split("."))
                root = parent(normalized)
                if root != normalized:
                    for group in fields.values():
                        if root in group:
                            group[normalized] = True
                            break
            schema = replace(schema, fields=fields)
            check_names(query, schema, scope)
        if monotonic() >= deadline:
            return timeout
        # Annotation needs the original text even on a continuation.
        request = replace(query, offset=0) if query.tool == "read_untrusted" else query
        result = reader.run(request, scope)
        if monotonic() >= deadline:
            return timeout
        response = prepare(result, query, scope)
    except TimeoutError:
        return timeout
    except budget.CancelledCall:
        return item({"code": "error", "reason": "The call was cancelled.", "rows": []})
    except ParameterError as error:
        response = item({"code": "error", "reason": str(error)})
        if size(response) > scope.max_bytes:
            response = item(
                {"code": "error", "reason": "Check the parameter names in the tool schema."}
            )
        if isinstance(error, Refusal):
            response = RefusedResult(response)
    except Exception as error:
        logger.exception("The tool call failed.")
        body: Row = {"code": "error", "kind": type(error).__name__}
        if name == "read_untrusted" and isinstance(error, ValueError):
            body["reason"] = "Check event_id and field. Select a flagged string in a visible event."
        response = item(body)
    return timeout if monotonic() >= deadline else response
