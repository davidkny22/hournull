# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run a single question and preserve completed turns at the deadline."""

import asyncio
import tomllib
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from time import monotonic

from hournull.agents import OutsideResult
from hournull.models import (
    Conversation,
    ModelAdapter,
    Object,
    ProviderError,
    ProviderRefusal,
    RetryableError,
    ToolCall,
    ToolResult,
    Turn,
)

from .grading import ToolResult as Evidence
from .questions import Question

_FOLDER = Path(__file__).parents[1] / "data" / "agent"
with (_FOLDER / "messages.toml").open("rb") as stream:
    MESSAGES = tomllib.load(stream)


def instructions(baseline: bool) -> str:
    """Return the instructions for an agent, without tools when `baseline` is true."""
    name = "no-server" if baseline else "reference"
    return (_FOLDER / f"{name}-instructions.md").read_text(encoding="utf-8").strip()


@dataclass
class Attempt:
    """The messages, measurements and outcome of one try at a question."""

    outside: bool = False
    result: OutsideResult | None = None
    messages: list[Object] = field(default_factory=list)
    turns: list[Turn] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    final: str | None = None
    seconds: float | None = None
    stopped: str | None = None
    error: str | None = None
    calls: int = 0
    requests: int = 0
    retry_after: float | None = None
    offsets: dict[Path, int] = field(default_factory=dict)
    # The agent ids and offsets of the failed tries whose session this one goes on with.
    resumed: list[tuple[str, dict[Path, int]]] = field(default_factory=list)

    @property
    def refused(self) -> bool:
        # A provider may add its own category, as in "refusal (cyber)".
        """Whether the provider refused or filtered the reply."""
        return (self.stopped or "").partition(" (")[0] in (
            "refusal",
            "content_filter",
            "content_filtered",
            "guardrail_intervened",
            "sensitive",
        )


def _restore(conv: Conversation, before: Conversation) -> None:
    """Take back everything a late request changed, an adapter's own attributes included."""
    vars(conv).clear()
    vars(conv).update(vars(before))


type Invoke = Callable[[ToolCall], Awaitable[tuple[ToolResult, Evidence]]]


def message(q: Question) -> str:
    """Return the question and its expected answer type as the agent receives them."""
    shape = MESSAGES["shapes"][q.answer_type]
    return f"{q.wording}\nThe expected answer type is: {q.answer_type}. Its value is {shape}."


async def ask(
    adapter: ModelAdapter, conv: Conversation, q: Question, invoke: Invoke, cap: float, run: Attempt
) -> None:
    """Ask one question and run tool calls until the agent answers or time runs out.

    The outcome is stored in `run`. Raise RetryableError, ProviderRefusal and any unexpected
    failure.
    """
    prompt = message(q)
    run.messages.append({"role": "user", "text": prompt})
    pending: list[ToolCall] = []
    results: list[ToolResult] = []

    before: Conversation | None = None

    def finish_tools(error: str | None = None) -> None:
        if error:
            results.extend(ToolResult(c.id, error, True) for c in pending[len(results) :])
        for result in results:
            run.messages.append({"role": "tool", **asdict(result)})
        adapter.add_tool_results(conv, results)

    class Deadline(Exception):
        pass

    def elapsed_time() -> float:
        elapsed = monotonic() - start
        if elapsed >= cap:
            raise Deadline
        return elapsed

    start = monotonic()
    timer = asyncio.timeout(cap)
    try:
        async with timer:
            adapter.add_question(conv, prompt)
            while True:
                await asyncio.sleep(0)
                before = conv.copy()
                elapsed_time()
                run.requests += 1
                turn = await adapter.turn(conv)
                elapsed = elapsed_time()
                before = None
                run.turns.append(turn)
                pending = turn.tool_calls
                run.messages.append(
                    {
                        "role": "assistant",
                        "text": turn.text,
                        "tool_calls": [asdict(c) for c in pending],
                        "usage_raw": turn.usage_raw,
                    }
                )
                results = []
                if turn.stopped or not pending:
                    run.stopped = turn.stopped
                    if pending and not run.refused:
                        finish_tools("reply cut short")
                    run.final = turn.text
                    run.seconds = elapsed
                    return
                for call in pending:
                    elapsed_time()
                    if call.error or call.arguments is None:
                        result = ToolResult(call.id, call.error or "Invalid tool arguments.", True)
                        evidence = Evidence(result.text, True)
                    else:
                        run.calls += 1
                        result, evidence = await invoke(call)
                    elapsed_time()
                    run.evidence.append(evidence)
                    results.append(result)
                finish_tools()
                pending = []
    except (TimeoutError, Deadline) as exc:
        if isinstance(exc, TimeoutError) and not timer.expired():
            run.seconds = monotonic() - start
            raise
        run.seconds = cap
        if before is not None:
            _restore(conv, before)
        if pending:
            finish_tools("time limit reached")
    except (RetryableError, ProviderRefusal):
        run.seconds = monotonic() - start
        raise
    except ProviderError as exc:
        run.seconds = monotonic() - start
        # An unexpected SDK failure is not a rejected model response.
        if exc.sdk_error is not None:
            raise exc.sdk_error from None
        run.stopped = str(exc)
        run.final = run.turns[-1].text if run.turns else ""
    except Exception:
        run.seconds = monotonic() - start
        raise
