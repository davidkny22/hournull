# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise competing commands with independent log stores."""

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from time import monotonic, sleep

from hournull.cli import main
from tests.bench.test_runner import bench as bench


def test_invalid_questions_leave_no_output(bench, question, put):
    put()
    question(query="select 1")
    bench[-1] = "comparisons/sample"
    assert main(bench) == 1
    assert not Path("comparisons").exists()


def test_competing_commands(bench, question, put, tmp_path):
    put()
    question(wording="Hold this question.", query="select 1", keys={"default": 1})
    out = tmp_path / "comparison"
    bench[-1] = str(out)
    other = tmp_path / "other"
    other.mkdir()
    for name in ("team", "questions", "hournull-data"):
        shutil.copytree(name, other / name)
    command = [sys.executable, "-m", "hournull"]
    # Allow for server startup, but always stop the waiting benchmark.
    first = subprocess.Popen(  # noqa: S603
        [*command, *bench], env={**os.environ, "HOLD_TURN": "1"}
    )
    try:
        deadline = monotonic() + 60
        while not Path("waiting").exists():
            assert first.poll() is None and monotonic() < deadline
            sleep(0.05)
        for args in (bench, ["report", str(out)]):
            result = subprocess.run(  # noqa: S603
                [*command, *args],
                cwd=other,
                env={**os.environ, "HOURNULL_PATH": str(other)},
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            assert result.returncode == 1, result.stderr
            assert str(out) in result.stderr and "another run" in result.stderr.lower()
            assert not (other / "requests").exists()
            assert not (out / "results.json").exists()
    finally:
        if first.poll() is None:
            # The Windows virtual environment launcher has a separate PID.
            if Path("waiting").exists():
                os.kill(int(Path("pid").read_text()), signal.SIGTERM)
            else:
                first.kill()
        first.wait(timeout=10)
    subprocess.run([*command, *bench], timeout=90, check=True)  # noqa: S603
    assert (out / "report.html").is_file()
