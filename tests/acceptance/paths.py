# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Run the installed command and read its published events."""

import os
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from queue import Queue
from threading import Thread
from time import monotonic

from hournull import ocsf
from hournull.config.schema import Scope
from hournull.store import DuckDBBackend
from hournull.store.contract import TypedQuery

# Bound stalled commands independently of the speed of a poll or a query.
TIMEOUT = 30
INGEST = ("ingest", "--dataset", "web")
# Let short synthetic files settle between polls. Reports signal completion.
WATCH = (*INGEST, "--watch", "logs", "--watch-interval", "0.05", "--watch-settle", "0.05")


def rows(root):
    """Return all published events after checking that each is valid OCSF."""
    reader = DuckDBBackend(root / "hournull-data").open_readonly()
    result = reader.run(TypedQuery("search_events"), Scope(("*",), ("*",)))
    assert not result.truncated and result.total_matched == len(result.rows)
    for row in result.rows:
        assert not ocsf.validate(row["event"]), row
    return result.rows


def environment(root, hook):
    """Return the environment of a child command, with the fault that hook names."""
    team = Path(root, "packs").is_dir()
    env = dict(os.environ, HOURNULL_PATH=str(root) if team else "")
    if hook:
        env["TEST_TIMEOUT"] = str(TIMEOUT)
        env["PYTHONPATH"] = os.pathsep.join(
            [str(Path(__file__).with_name("hooks")), env.get("PYTHONPATH", "")]
        )
        env["TEST_POINT"] = hook
    return env


def run(root, *args, hook="", status=0):
    """Run a command, check its exit code and return its output."""
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hournull", *args],
        cwd=root,
        env=environment(root, hook),
        text=True,
        capture_output=True,
        timeout=TIMEOUT,
    )
    assert result.returncode == status, (result.stdout, result.stderr)
    return result.stdout


@contextmanager
def live(root, *args, hook=""):
    """Start a command. Yield its process and a function that waits for a text in its output."""
    lines = Queue()
    with subprocess.Popen(  # noqa: S603
        [sys.executable, "-u", "-m", "hournull", *args],
        cwd=root,
        env=environment(root, hook),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE,
    ) as process:

        def collect():
            for line in process.stdout:
                lines.put(line.rstrip())
            lines.put(None)

        thread = Thread(target=collect, daemon=True)
        thread.start()

        def until(text):
            end = monotonic() + TIMEOUT
            output = []
            while True:
                line = lines.get(timeout=max(0, end - monotonic()))
                assert line is not None, (text, output)
                output.append(line)
                if text in line:
                    return output

        try:
            yield process, until
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=TIMEOUT)
            thread.join(timeout=TIMEOUT)


def mutation(name):
    """Return the name if HOURNULL_TEST_FAULT holds it, and an empty text otherwise."""
    return name if os.environ.get("HOURNULL_TEST_FAULT") == name else ""
