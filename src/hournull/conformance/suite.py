# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run the checks in order, go on after a failure and report each result."""

from pathlib import Path
from tempfile import TemporaryDirectory
from traceback import extract_tb

from hournull.config import Config
from hournull.ocsf import validate

from . import discovery, lifecycle, queries, server
from .fixture import ALL, EVENTS
from .session import Session, backend

CHECKS = (
    lifecycle.stage,
    lifecycle.staged_visibility,
    lifecycle.publish_after_exit,
    lifecycle.existing_handle,
    lifecycle.publish_twice,
    lifecycle.context_queries,
    lifecycle.context_limit,
    lifecycle.context_scope,
    lifecycle.replace_context,
    discovery.schema,
    discovery.describe_store,
    discovery.class_scope,
    discovery.dataset_scope,
    discovery.selections,
    queries.deadline,
    queries.time_from,
    queries.time_to,
    queries.time_asc,
    queries.time_desc,
    queries.after_total,
    queries.timeline,
    queries.count_by,
    queries.top_values,
    queries.flagged_markers,
    queries.read_untrusted,
    queries.unflagged_field,
    discovery.scoped_tools,
    queries.combined,
    *queries.OPERATORS,
    server.envelope,
    server.audit,
)


def run(config: Config, path: Path | None) -> int:
    """Run every check on the configured store and print one line for each.

    Return 0 if all pass. Return 1 for an invalid test event, a failed check or a nonempty store.
    """
    for dataset, event in EVENTS:
        if errors := validate(event.event):
            problem = errors[0]
            print(
                f"The built-in test event {dataset}/{event.hz_event_id} is not valid OCSF "
                f"at {problem.path}: {problem.reason} Install hournull again."
            )
            return 1
    store = backend(config)
    reader = store.open_readonly()
    if reader.schema(ALL).datasets:
        print(
            "The store already holds a dataset. Name an empty store "
            "in hournull.toml or the file you pass to --config."
        )
        return 1
    failed = 0
    with TemporaryDirectory() as root:
        # The server only accepts the real path of a spill folder. The system's temporary folder can
        # lie behind a link on macOS and have a shortened name on Windows.
        session = Session(store, reader, path, Path(root).resolve() / "audit")
        for check in CHECKS:
            try:
                check(session)
            except Exception as error:
                failed += 1
                frame = extract_tb(error.__traceback__)[-1]
                reason = f"{type(error).__name__}: {error} ({frame.filename}:{frame.lineno})"
                print(f"FAIL {check.__name__} {reason}", flush=True)
            else:
                print(f"PASS {check.__name__}", flush=True)
    print(f"{len(CHECKS) - failed} passed, {failed} failed.")
    return int(bool(failed))
