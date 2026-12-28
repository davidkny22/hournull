# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Interrupt an import at journal or ID file writes, then import again."""

import os
import subprocess
import sys
from datetime import timedelta

import pytest

from .test_import import ROOT, doc, messages, run

CHILD = """
import os,sys
from datetime import datetime
from hournull.cli import main
from hournull.intake import watch,journal
from hournull.intake.opensearch import ledger
watch.now=lambda:datetime.fromisoformat(sys.argv[1])
append=journal.append
replay=ledger.replay
def interrupt(*args):
    if sys.argv[2]=="after":
        append(*args)
    if sys.argv[2]=="published":
        replay(*args)
        if 2 not in args[1]["counts"].values():
            return
    os._exit(17)
if sys.argv[2]=="published":
    ledger.replay=interrupt
else:
    journal.append=interrupt
sys.exit(main(["ingest","--source","siem","--since",sys.argv[3]]))
"""


@pytest.mark.parametrize("phase", ["before", "after", "published"])
@pytest.mark.parametrize("closing", [False, True])
def test_crash(cluster, closing, phase):
    c = cluster
    c.docs = [doc(c, "first")]
    assert run(c) == 0
    c.docs.append(doc(c, "second"))
    if closing:
        c.now += timedelta(days=1)
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", CHILD, c.now.isoformat(), phase, c.start.isoformat()], timeout=30
    )
    assert result.returncode == 17
    if phase != "before":
        c.docs.pop()
    else:
        abandoned = list(ROOT.rglob("*.tmp"))
        assert any("_sources" in p.parts for p in abandoned)
        for p in abandoned:
            old = (c.now - timedelta(days=2)).timestamp()
            os.utime(p, (old, old))
    assert run(c) == 0
    assert run(c) == 0
    assert messages() == ["first", "second"]
    assert not list(ROOT.rglob("*.tmp"))
    assert bool(list((ROOT / "_sources/siem").glob("*.sqlite"))) != closing
