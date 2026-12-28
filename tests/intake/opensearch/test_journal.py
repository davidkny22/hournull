# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep following when a journal is unavailable at startup or publication."""

from pathlib import Path

import pytest

from hournull.cli import main
from hournull.intake import watch

from .test_import import CMD, LOG, ROOT, doc, messages, run


def test_first_lock(cluster, monkeypatch, capsys):
    cluster.docs = [doc(cluster, "one")]
    original = Path.open
    polls = []

    def locked(path, *args, **kwargs):
        if not polls and path.name == "_ingested.lock":
            raise PermissionError
        return original(path, *args, **kwargs)

    def tick(delay):
        polls.append(capsys.readouterr())
        if len(polls) == 2:
            raise KeyboardInterrupt

    monkeypatch.setattr(Path, "open", locked)
    monkeypatch.setattr(watch.time, "sleep", tick)
    assert main([*CMD, "--follow", "--since", cluster.start.isoformat()]) == 0
    assert "failed" in polls[0].err and "written 1" in polls[1].out
    assert messages() == ["one"]


@pytest.mark.parametrize("point", ["part", "ids", "publish"])
def test_staging(cluster, monkeypatch, capsys, point):
    cluster.docs = [doc(cluster, "one")]
    original = Path.open

    def move(path, *args, **kwargs):
        if path.name == "_ingested.lock" and list(ROOT.rglob("*.parquet.tmp")):
            pattern = "*.parquet.tmp" if point == "part" else "_sources/*/*.tmp"
            next(ROOT.glob(pattern) if point == "ids" else ROOT.rglob(pattern)).rename("quarantine")
        return original(path, *args, **kwargs)

    def deny(path, target):
        raise OSError

    with monkeypatch.context() as patch:
        if point == "publish":
            patch.setattr(Path, "rename", deny)
        else:
            patch.setattr(Path, "open", move)
        assert run(cluster) == 1
    out = capsys.readouterr().out
    assert LOG.exists() == (point == "publish")
    assert ("written 1, rejected 0" if point == "publish" else "written 0, rejected 1") in out
    assert run(cluster) == 0
    assert messages() == ["one"]
