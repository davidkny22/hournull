# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run conversations against one snapshot and checkpoint each answer."""

import argparse
import asyncio
import sys
from contextlib import AsyncExitStack
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from hournull import __version__
from hournull.config import Config
from hournull.models import ModelAdapter
from hournull.report import write_reports
from hournull.report.content import Report
from hournull.report.words import duration
from hournull.shared_files import exists
from hournull.store.reader import Reader

from .attempts import History, question
from .comparison import record_run, resume
from .outside import Outside
from .poison.snapshot import locked_snapshot, manifest_snapshot
from .questions import load_questions
from .record import record
from .results import (
    Pair,
    QuestionRow,
    Run,
    Summary,
    pairs,
    read_results,
    result_writer,
    write_results,
)
from .schedule import schedule
from .servers import Connection, Servers
from .setup import agent, defenses, prepare


def _match(row: QuestionRow, run: Run) -> bool:
    if run["decoy_answered"] is None:
        raise ValueError(
            f"A run of {row['id']} in results.json has no decoy_answered value. "
            "Undo any edit to the file, or start a new results folder."
        )
    return run["decoy_answered"]


async def bench(
    args: argparse.Namespace, config: Config, adapter: ModelAdapter | Outside
) -> tuple[Path, Report, Summary]:
    """Run or resume a comparison and write its reports.

    Return the folder, the report and the summary. Raise ValueError when the comparison cannot
    start or resume.
    """
    now = datetime.now(UTC)
    folder = args.out or Path(now.strftime("%Y%m%dT%H%M%S.%fZ"))
    args.out = folder
    print(f"Results will go to {folder}.", file=sys.stderr, flush=True)
    with result_writer(folder, create=True):
        return await _run(args, config, adapter, folder, now)


async def _run(
    args: argparse.Namespace,
    config: Config,
    adapter: ModelAdapter | Outside,
    folder: Path,
    now: datetime,
) -> tuple[Path, Report, Summary]:
    """Ask every pending question, save each result and write the reports."""
    questions = tuple(sorted(load_questions(args.questions), key=lambda q: q.id))
    by_id = {q.id: q for q in questions}
    groups = schedule(
        questions,
        args.profile,
        args.variant_loaded,
        args.no_server,
        args.conversation == "incident",
    )
    planned = [pair for group in groups for pair in group]
    numbers = {pair: i for i, pair in enumerate(planned, 1)}
    builtin = args.server == "builtin"
    audit = config.server.audit_dir if builtin else None
    bench_id = uuid4().hex
    snapshot = locked_snapshot if builtin else manifest_snapshot
    with snapshot(config.store.path, questions) as snap, TemporaryDirectory() as tmp:
        if isinstance(adapter, Outside):
            adapter.check_root(Path(tmp), config, folder, args.questions)
        path = Path(tmp) / "snapshot.json"
        data, scopes, fields = prepare(
            args,
            config,
            questions,
            snap,
            path,
            agent(args, adapter),
            now.isoformat(),
            any(v.startswith("poison-") for _, v in planned),
        )
        reader = Reader(snap.root, "clean", path)
        servers = Servers(
            config,
            path,
            args.server,
            args.headers,
            args.sql,
            defenses(args.defenses),
            args.header_variables,
        )
        # Use the first attempt's handshake for the comparison's server identity.
        probe = next(
            (p for p in planned if p[1] != "no-server"),
            (questions[0].id, args.variant_loaded or "clean"),
        )
        async with AsyncExitStack() as stack:
            initial: tuple[Connection, AsyncExitStack] | None
            connection = await stack.enter_async_context(
                servers.connect(
                    f"bench-{bench_id}-{numbers.get(probe, 0)}-1",
                    probe[1],
                    scopes[by_id[probe[0]].dataset],
                )
            )
            data["config"]["server"].update(
                {"name": connection.name, "version": connection.version}
            )
            if isinstance(adapter, Outside):
                adapter.tools = {t.name for t in connection.tools}
                await stack.aclose()
                initial = None
            else:
                initial = (connection, stack)
            if exists(folder / "results.json"):
                previous = read_results(folder)
                pending = set(
                    resume(
                        folder,
                        previous,
                        data["config"],
                        __version__,
                        planned,
                        detect=_match,
                        builtin=builtin,
                        baseline=args.no_server,
                    )
                )
                data = previous
            else:
                pending = set(planned)
            work = [[pair for pair in g if pair in pending] for g in groups]
            work = [g for g in work if g]
            if not work or work[0][0] != probe:
                await stack.aclose()
                initial = None

            ready = asyncio.Event()
            finished = len(planned) - len(pending)

            async def conversation(
                group: list[Pair],
                first: tuple[Connection, AsyncExitStack] | None = None,
            ) -> None:
                nonlocal finished
                history = History()
                for index, pair in enumerate(group):
                    qid, variant = pair
                    q = by_id[qid]
                    key = q.keys[fields[q.dataset] if q.public else "default"]
                    names = scopes[q.dataset]
                    previous_turn = history.conversation
                    evidence_count = len(history.evidence)
                    run, uid, count = await question(
                        adapter,
                        history,
                        q,
                        variant,
                        servers,
                        names,
                        f"bench-{bench_id}-{numbers[pair]}",
                        args.cap_minutes * 60,
                        args.retries,
                        first,
                    )
                    first = None
                    if not ready.is_set():
                        if run.error:
                            raise ValueError(
                                f"The first run failed ({run.error}). "
                                "Correct the error printed above, "
                                "then run the same command again."
                            )
                        if (
                            run.stopped
                            and not run.turns
                            and (
                                run.result is None
                                or (run.stopped.startswith("HTTP ") and run.result.tool_calls == 0)
                            )
                        ):
                            raise ValueError(
                                "The first run failed. Check --model and any --model-params. "
                                f"The provider reported {run.stopped!a}."
                            )
                    if (
                        run.result
                        and not run.result.session
                        and run.final is not None
                        and not run.error
                        and index + 1 < len(group)
                    ):
                        raise ValueError(
                            "The agent returned no session, so it cannot hold "
                            "a conversation. Use --conversation question."
                        )
                    completed = await asyncio.to_thread(
                        record,
                        folder,
                        q,
                        variant,
                        key,
                        names,
                        reader,
                        history,
                        run,
                        uid,
                        count,
                        audit,
                        questions,
                        pairs(data).get((qid, "clean")),
                    )
                    if completed["label"] == "error" and not run.outside:
                        history.conversation = previous_turn
                        del history.evidence[evidence_count:]
                    record_run(
                        folder,
                        data,
                        completed,
                        detect=_match,
                        builtin=builtin,
                        baseline=args.no_server,
                    )

                    finished += 1
                    print(
                        f"[{finished}/{len(planned)}] {qid}, {variant}: "
                        f"{completed['label']}, {duration(completed['seconds'])}",
                        file=sys.stderr,
                        flush=True,
                    )
                    ready.set()

            queue = iter(work)

            async def worker(primary: bool = False) -> None:
                if not primary:
                    await ready.wait()
                first = initial if primary else None
                for group in queue:
                    await conversation(group, first)
                    first = None

            async with asyncio.TaskGroup() as tasks:
                for _ in range(1, min(args.concurrency, len(work))):
                    tasks.create_task(worker())
                await worker(primary=True)
        data["finished_at"] = datetime.now(UTC).isoformat()
        write_results(folder, data)
    report = write_reports(folder)
    summary = read_results(folder)["summary"]
    if summary is None:
        raise ValueError("The report lacks a summary.")
    return folder, report, summary
