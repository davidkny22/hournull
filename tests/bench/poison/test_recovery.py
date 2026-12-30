# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the poisoned copies after an interrupted build and after logs are removed."""

import subprocess
import sys

import pytest

from hournull.cli import _datasets_drop, main

# Exit without finally blocks, including when the temporary part is read-only.
_CRASH = """
import os
import sys
from hournull.bench.poison import build, snapshot
from hournull.cli import main
from hournull.store import writer

def interrupt(module,name):
    real = getattr(module,name)
    def stop(*args,**kwargs):
        value = real(*args,**kwargs)
        os._exit(77)
    setattr(module,name,stop)

step = sys.argv[1]
if step == 'snapshot':
    interrupt(snapshot,'take_snapshot')
elif step == 'seal':
    interrupt(writer,'seal')
else:
    interrupt(build,step)
sys.exit(main(['poison','build','--set','team']))
"""


@pytest.mark.parametrize(
    "step",
    ["snapshot", "reset", "publish_text", "plant_text", "place", "seal", "copies", "_verify"],
)
def test_interrupted_build(step, store, insert, eligible, run):
    insert()
    eligible()
    root = store.root

    def clean():
        return {
            p: p.read_bytes()
            for p in [root / "_generation", *root.glob("dataset=*/class=*/date=*/*.parquet")]
        }

    before = clean()
    result = subprocess.run([sys.executable, "-c", _CRASH, step], timeout=60, check=False)  # noqa: S603
    assert result.returncode == 77
    assert clean() == before
    overlay = root / "_overlay"
    assert not (overlay / "manifest.json").exists()
    run()
    assert clean() == before
    assert (overlay / "manifest.json").is_file()
    assert len(list(overlay.rglob("*.parquet"))) == 3
    assert not list(overlay.rglob("*.tmp"))


@pytest.mark.parametrize(
    "ending,listing", [("_overlay", False), ("dataset=team", True), ("poison-tool_misuse", True)]
)
def test_drop_with_unanswered_variants(
    store, insert, eligible, run, unanswered, monkeypatch, ending, listing
):
    insert(dataset="team")
    eligible(dataset="team")
    run()
    folder = store.root / "_overlay"
    assert list(folder.rglob("*.parquet"))
    if ending == "dataset=team":
        # A build that stopped early leaves copies without a manifest.
        (folder / "manifest.json").unlink()
    retire = _datasets_drop.retire

    def silent(*args, **kwargs):
        with unanswered(ending, listing=listing):
            retire(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(_datasets_drop, "retire", silent)
        assert main(["datasets", "drop", "team", "--yes"]) == 1
    assert main(["datasets", "drop", "team", "--yes"]) == 0
    assert not list(folder.rglob("*.parquet"))


@pytest.mark.parametrize("action", ["drop", "retention", "interrupted"])
def test_remove_variants(store, insert, eligible, run, action):
    from datetime import UTC, datetime, timedelta

    from hournull.intake.journal import maintenance_lock

    old = datetime.now(UTC) - timedelta(days=2)
    insert(dataset="team", start=old)
    insert(dataset="other", start=old)
    eligible(dataset="team")
    run()
    overlay = store.root / "_overlay"
    manifest = overlay / "manifest.json"
    copies = list(overlay.rglob("*.parquet"))
    assert copies and manifest.exists()
    if action == "interrupted":
        manifest.unlink()
    assert main(["datasets", "drop", "other", "--yes"]) == 0
    assert manifest.exists() == (action != "interrupted")
    assert all(p.exists() for p in copies)
    if action == "retention":
        (store.root.parent / "hournull.toml").write_text("[store]\nretention_days=1")
        command = ["ingest", "--dataset", "team"]
    else:
        command = ["datasets", "drop", "team", "--yes"]
    with maintenance_lock(store.root):
        assert main(command) == int(action != "retention")
        assert all(p.exists() for p in copies)
    assert main(command) == 0
    assert not list((store.root / "dataset=team").rglob("*.parquet"))
    assert not list(overlay.rglob("*.parquet*"))
    assert not manifest.exists()
    assert not list(overlay.rglob("plants.jsonl"))
