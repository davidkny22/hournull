# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that an open reader sees published events and replaced context records."""

import json
import subprocess
import sys
from dataclasses import asdict, replace

from hournull.store.contract import StageReceipt, TypedQuery

from .fixture import ALL, BASE, CONTEXT, DATASETS, EVENTS
from .session import Session, equal


def stage(s: Session) -> None:
    """Stage the test events in another process and check the receipts."""
    data = subprocess.check_output(  # noqa: S603
        [sys.executable, *s.command("stage"), BASE.isoformat()], timeout=ALL.max_seconds
    )
    s.receipts = [StageReceipt(**r) for r in json.loads(data)]
    equal("Receipt count", len(s.receipts), len(DATASETS))
    for receipt in s.receipts:
        equal("Nonempty staged names", bool(receipt.staged) and all(receipt.staged), True)
        equal("Positive bytes written", receipt.bytes_written > 0, True)


def staged_visibility(s: Session) -> None:
    """Check that a reader sees no staged events."""
    reader = s.store.open_readonly()
    result = reader.run(TypedQuery("search_events"), ALL)
    equal("Visible staged events", (result.total_matched, len(result.rows)), (0, 0))
    equal("Staged datasets", reader.schema(ALL).datasets, ())


def publish_after_exit(s: Session) -> None:
    """Publish the staged events after the process that wrote them has ended."""
    for receipt in s.receipts:
        s.store.publish(receipt.staged)
    equal(
        "Published events",
        s.store.open_readonly().run(TypedQuery("search_events"), ALL).total_matched,
        len(EVENTS),
    )


def existing_handle(s: Session) -> None:
    """Check that a reader opened before the publication sees the events."""
    equal(
        "Events on next call",
        s.reader.run(TypedQuery("search_events"), ALL).total_matched,
        len(EVENTS),
    )


def publish_twice(s: Session) -> None:
    """Check that publishing the same events again adds none."""
    for receipt in s.receipts:
        s.store.publish(receipt.staged)
    equal(
        "Events after replay",
        s.reader.run(TypedQuery("search_events"), ALL).total_matched,
        len(EVENTS),
    )


def context_queries(s: Session) -> None:
    """Check what lookup_context finds for each kind of record, and which fields it flags."""
    s.store.replace_context(DATASETS[0], iter(CONTEXT))
    for kind, key, indices in (
        ("service", "Db", [0]),
        ("owner", "OPS", [0, 2]),
        ("owner", "DATA", [0]),
        ("asset", "NODE0", [2]),
        ("asset", "192.0.2.1", [2]),
        ("change", "DB", [4, 3]),
    ):
        result = s.reader.run(TypedQuery("lookup_context", kind=kind, key=key), ALL)
        equal(kind, result.total_matched, len(indices))
        for i in indices:
            row = asdict(CONTEXT[i])
            if kind == "service":
                row["depended_on_by"] = ["web"]
            flags = {k for k, v in row.items() if isinstance(v, str | list)}
            if row["time"]:
                row["time"] = row["time"].isoformat(timespec="microseconds")
            if row not in result.rows:
                equal(kind, result.rows, row)
            index = result.rows.index(row)
            if kind == "change":
                equal("Newest first", index, indices.index(i))
            equal(kind, result.flagged[index], flags)


def context_limit(s: Session) -> None:
    """Check the row limit, the offset and the order of changes in lookup_context."""
    query = TypedQuery("lookup_context", kind="change", key="db")
    result = s.reader.run(query, replace(ALL, max_rows=1))
    equal("Context rows", len(result.rows), 1)
    equal("Newest change", result.rows[0].get("summary"), "last")
    equal("Matching changes", result.total_matched, 2)
    equal("Truncated context", result.truncated, True)
    for offset, summaries in ((1, ["first"]), (2, [])):
        page = s.reader.run(replace(query, offset=offset), replace(ALL, max_rows=1))
        equal("Remaining changes", [row["summary"] for row in page.rows], summaries)
        equal("Matching changes", page.total_matched, 2)
        equal("End of changes", page.truncated, False)


def context_scope(s: Session) -> None:
    """Check that a scope hides the context records of other datasets."""
    from hournull.config.schema import Scope

    q = TypedQuery("lookup_context", kind="service", key="db")
    for dataset, count in zip(DATASETS, (1, 0), strict=True):
        equal(dataset, len(s.reader.run(q, Scope((dataset,), ())).rows), count)


def replace_context(s: Session) -> None:
    """Check that new context records replace all earlier ones of the dataset."""
    s.store.replace_context(DATASETS[0], CONTEXT[:1])
    for name, count in (("db", 1), ("web", 0)):
        result = s.reader.run(TypedQuery("lookup_context", kind="service", key=name), ALL)
        equal(name, len(result.rows), count)
        if count:
            equal("Remaining dependencies", result.rows[0]["depended_on_by"], [])
    equal(
        "Old assets",
        s.reader.run(TypedQuery("lookup_context", kind="asset", key="node0"), ALL).rows,
        [],
    )
