# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check single changes to a chain recorded by the server."""

import json
from collections import Counter
from copy import deepcopy
from itertools import combinations
from shutil import copytree

import pytest

from hournull.cli import main
from tests.server.connections import client, run

from .sessions import add, events, prepare


def fields(container, prefix=()):
    """Yield the path and the value of every field at any depth."""
    items = container.items() if isinstance(container, dict) else enumerate(container)
    for key, value in items:
        path = (*prefix, key)
        yield path, value
        if isinstance(value, dict | list):
            yield from fields(value, path)


def edits(value):
    """Yield the name of each kind of edit with the value it puts in place."""
    yield "remove field", None
    if value is not None:
        yield "null", None
    if isinstance(value, bool):
        yield "boolean", not value
    elif isinstance(value, str):
        yield "string", value + "x"
    elif isinstance(value, int | float):
        yield "number", type(value)(0 if value else 1)


def changes(log):
    """Yield each changed copy with the index of its first bad line, or None."""
    for i, event in enumerate(log):
        for path, value in fields(event):
            for kind, replacement in edits(value):
                rows = deepcopy(log)
                parent = rows[i]
                for key in path[:-1]:
                    parent = parent[key]
                if kind == "remove field":
                    del parent[path[-1]]
                else:
                    parent[path[-1]] = replacement
                # Only the edited event can be the first bad line.
                yield kind, i, path, rows, i

        # The next event loses its predecessor. Removing the tail leaves a valid
        # prefix. Recomputing fingerprints after an edit takes a second change.
        yield "remove line", i, (), log[:i] + log[i + 1 :], i if i + 1 < len(log) else None
        for j in range(len(log) + 1):
            rows = log.copy()
            rows.insert(j, event)
            # A copy at its original position fits. The second equal line fails.
            yield "copy", i, (j + 1,), rows, j + (i == j)

    for i, j in combinations(range(len(log)), 2):
        rows = log.copy()
        rows[i], rows[j] = rows[j], rows[i]
        # The earlier replacement has the wrong predecessor.
        yield "exchange", i, (j + 1,), rows, i


def test_single_changes(tmp_path, capsys):
    path, _ = prepare(tmp_path)
    add(path, "reader")

    async def exercise():
        async with client(path, None, "reader", None) as agent:
            assert not (await agent.call_tool("search_events", {})).is_error
            assert (await agent.call_tool("unknown_tool", {})).is_error
            assert (await agent.call_tool("search_events", {"limit": 0})).is_error
            assert not (await agent.call_tool("describe_store", {})).is_error

    run(exercise())
    log = events(path, 4)
    assert [row.get("status_detail") for row in log] == [None, "refused", "error", None]
    root = copytree(tmp_path / "hournull-audit", tmp_path / "copy")
    # Join daily files in order so every position has one line number across midnight.
    output, *rest = sorted(root.glob("audit-*.jsonl"))
    original = b"".join(p.read_bytes() for p in [output, *rest])
    for p in rest:
        p.unlink()

    def check(rows):
        output.write_bytes(
            b"".join(json.dumps(row, separators=(",", ":")).encode() + b"\n" for row in rows)
        )
        code = main(["audit", "verify", "--dir", str(root)])
        out, err = capsys.readouterr()
        return code, out, err

    def summary(rows):
        digest = rows[-1]["attestation_list"][0]["fingerprint"]["value"]
        return f"Verified events in the chain: {len(rows)}.", f"The last fingerprint is {digest}."

    code, out, err = check(log)
    assert output.read_bytes() == original
    assert code == 0, err
    assert all(line in out for line in summary(log))
    counts = Counter()
    failures = []
    for kind, index, field, rows, first in changes(log):
        counts[kind] += 1
        code, out, err = check(rows)
        if first is None:
            ok = (
                code == 0
                and all(line in out for line in summary(rows))
                and all(line not in out for line in summary(log))
            )
        else:
            ok = code == 1 and f"{output.name}, line {first + 1}." in err
        if not ok:
            expected = first + 1 if first is not None else "valid prefix"
            failures.append(
                f"{kind}, line {index + 1}, {field}, expected {expected}, got {code} {out}{err}"
            )
    assert set(counts) == {
        "remove field",
        "null",
        "string",
        "number",
        "boolean",
        "remove line",
        "copy",
        "exchange",
    }
    if failures:
        pytest.fail("\n".join(failures), pytrace=False)
