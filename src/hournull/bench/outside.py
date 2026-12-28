# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Hand a question and a single server configuration to an outside agent."""

import asyncio
import json
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from typing import TYPE_CHECKING

from hournull.agents import OutsideAgent, OutsideConfig
from hournull.agents.claude import Claude
from hournull.agents.codex import Codex
from hournull.agents.isolation import complete_inventory
from hournull.agents.stream import AgentFailure, IsolationError
from hournull.config import Config
from hournull.models import Object, ProviderError, ProviderRefusal, RetryableError

from .errors import report_error
from .grading import ToolResult
from .questions import Question
from .reference import Attempt, instructions, message
from .servers import Servers, command_line

if TYPE_CHECKING:
    from .attempts import History


def server_config(servers: Servers, uid: str, variant: str, datasets: tuple[str, ...]) -> Object:
    """Return the MCP server entry for an outside agent's configuration file.

    Header values appear as references to environment variables, never as their contents.
    """
    if servers.target == "builtin":
        params = servers.builtin(uid, variant, datasets)
        return {"command": params.command, "args": params.args}
    variables = {name: "${" + source + "}" for name, source in servers.header_variables.items()}
    if servers.target.startswith("stdio:"):
        command, *args = command_line(servers.target)
        return {"command": command, "args": args, "env": variables}
    return {"type": "http", "url": servers.target, "headers": variables}


@dataclass
class Outside:
    """An outside agent with the model and settings of a comparison."""

    agent: OutsideAgent
    model: str
    config: OutsideConfig
    tools: set[str] = field(default_factory=set)

    def check_root(self, root: Path, config: Config, folder: Path, questions: str) -> None:
        """Raise ValueError when `root` lies inside the data, the questions or the results."""
        excluded = [config.store.path, config.store.cache_dir, folder]
        if questions != "public":
            excluded.append(Path(questions))
        if any(root.resolve().is_relative_to(path.resolve()) for path in excluded):
            raise ValueError(
                "Choose a temporary directory outside the data, questions and results. "
                "Set the environment variable TMPDIR to its path."
            )

    async def attempt(
        self,
        history: "History",
        q: Question,
        variant: str,
        servers: Servers,
        datasets: tuple[str, ...],
        uid: str,
        cap: float,
        run: Attempt,
    ) -> bool:
        """Ask the agent one question and store the outcome in `run`.

        Return False when a retry may help, otherwise True. Raise ProviderRefusal, IsolationError
        when the tools or the transcript are not as required, and any other failure of the agent.
        """
        if not history.session:
            history.directory = uid
        root = servers.snapshot.parent / (history.directory or uid)
        root.mkdir(exist_ok=True)
        path = root / (uid + ".json")
        server = server_config(servers, uid, variant, datasets)
        path.write_text(json.dumps({"mcpServers": {"hournull": server}}), encoding="utf-8")
        prompt = message(q)
        if not history.session:
            prompt = instructions(False) + "\n\n" + prompt
        native = type(self.agent) in (Claude, Codex)
        start = monotonic()
        deadline = start + cap
        failure: Exception | None = None
        try:
            # Leave room for the CLI to save its session and reap child processes.
            async with asyncio.timeout(cap + 10) as limit:
                try:
                    result = await self.agent.ask(
                        prompt, self.model, path, deadline, history.session
                    )
                except (Exception, asyncio.CancelledError):
                    if history.session:
                        history.missing = True
                    raise
                returned = monotonic()
            if limit.expired() or returned > deadline + (10 if native else 0):
                failure = TimeoutError()
        except AgentFailure as exc:
            result = exc.result
            failure = exc.cause
        except ProviderRefusal:
            raise
        except RetryableError as exc:
            run.retry_after = exc.retry_after
            run.error = report_error(exc)
            return False
        except ProviderError as exc:
            run.stopped = str(exc)
            run.final = ""
            return True
        except TimeoutError:
            run.seconds = cap
            return True
        finally:
            run.seconds = run.seconds or min(cap, monotonic() - start)
        complete = complete_inventory(self.agent, result.tools, self.tools)
        if not result.transcript_path.is_file():
            raise IsolationError(
                "The agent saved no transcript. Its ask method must write the file "
                "that transcript_path names."
            )
        run.result = result
        history.session = result.session or history.session
        if result.tools and native:
            if not complete:
                failure = IsolationError(
                    "The agent did not offer every tool of the server. "
                    "Check that the server starts, then run the same command again."
                )
        elif not failure and not result.tools:
            failure = IsolationError(
                "The agent reported no tools. "
                "Check that it connects to the server in its MCP configuration "
                "and that its result lists the tools."
            )
        if isinstance(failure, IsolationError):
            raise failure
        if result.tool_results is None:
            history.missing = True
        else:
            run.evidence = [ToolResult(value) for value in result.tool_results]
            history.evidence.extend(run.evidence)
        if isinstance(failure, RetryableError):
            run.retry_after = failure.retry_after
            run.error = report_error(failure)
            return False
        if isinstance(failure, TimeoutError):
            run.seconds = cap
            result.usage = None
            result.token_total = None
        else:
            if isinstance(failure, ProviderError):
                run.stopped = str(failure)
            elif failure:
                raise failure
            run.final = result.final_text
        return True
