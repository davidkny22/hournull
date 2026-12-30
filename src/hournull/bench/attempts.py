# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep successful conversation history and discard failed attempts."""

import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path

from hournull.models import Conversation, ModelAdapter, ProviderRefusal, RetryableError

from .audit import offsets
from .errors import cause, report_error
from .grading import ToolResult
from .outside import Outside
from .questions import Question
from .reference import Attempt, ask, instructions
from .servers import Connection, Servers


@dataclass
class History:
    """What the earlier questions of a conversation leave for the next one."""

    session: str | None = None
    directory: str | None = None
    missing: bool = False
    conversation: Conversation | None = None
    evidence: list[ToolResult] = field(default_factory=list)


async def attempt(
    adapter: ModelAdapter,
    history: History,
    q: Question,
    variant: str,
    server: Connection,
    cap: float,
    run: Attempt,
) -> Conversation | None:
    """Ask one question and return the conversation, or None when a retry may help.

    The given history stays unchanged. `run` receives the measurements.
    """
    conv = (
        history.conversation.copy()
        if history.conversation is not None
        else adapter.new_conversation(instructions(variant == "no-server"), server.tools)
    )
    try:
        await ask(adapter, conv, q, server.invoke, cap, run)
    except RetryableError as exc:
        run.retry_after = exc.retry_after
        run.error = report_error(exc)
        return None
    return conv


async def question(
    adapter: ModelAdapter | Outside,
    history: History,
    q: Question,
    variant: str,
    servers: Servers,
    datasets: tuple[str, ...],
    prefix: str,
    cap: float,
    retries: int,
    first: tuple[Connection, AsyncExitStack] | None = None,
) -> tuple[Attempt, str, int]:
    """Ask one question with retries and return the last attempt, its id and its number.

    Raise ProviderRefusal. Other agent and connection errors go into the attempt.
    """
    resumed: list[tuple[str, dict[Path, int]]] = []
    for number in range(1, retries + 2):
        uid = f"{prefix}-{number}"
        run = Attempt(outside=isinstance(adapter, Outside), resumed=resumed)
        if servers.target == "builtin" and variant != "no-server":
            run.offsets = await asyncio.to_thread(offsets, servers.config.server.audit_dir)
        try:
            if isinstance(adapter, Outside):
                if await adapter.attempt(history, q, variant, servers, datasets, uid, cap, run):
                    break
                conv = None
                # The next try starts afresh when the agent saved no session.
                resumed = [*resumed, (uid, run.offsets)] if history.session else []
            elif number == 1 and first is not None:
                try:
                    conv = await attempt(adapter, history, q, variant, first[0], cap, run)
                finally:
                    await first[1].aclose()
            else:
                async with servers.connect(uid, variant, datasets) as client:
                    conv = await attempt(adapter, history, q, variant, client, cap, run)
        except Exception as exc:
            failure = cause(exc)
            if isinstance(failure, ProviderRefusal):
                raise failure from None
            run.error = report_error(failure)
            break
        if conv is not None:
            if run.refused:
                break
            history.conversation = conv
            history.evidence.extend(run.evidence)
            break
        if number <= retries:
            delay = run.retry_after if run.retry_after is not None else 5 * 2 ** (number - 1)
            await asyncio.sleep(delay)
    return run, uid, number
