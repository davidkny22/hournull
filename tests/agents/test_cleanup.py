# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""The CLI can exit while another process holds its output open."""

import asyncio
import os
import signal
import sys
from time import monotonic

from hournull.agents.process import launch

PROGRAM = """
import subprocess, sys
from pathlib import Path

print('{"type":"result","result":"answer"}', flush=True)
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(40)"],
                         start_new_session=True)
Path("child").write_text(str(child.pid))
"""


def test_detached_child(tmp_path):
    async def run():
        try:
            raw, code, expired = await launch(
                [sys.executable, "-c", PROGRAM], tmp_path, "", monotonic() + 60, closing=("result",)
            )
            assert not expired and code == 0
            assert raw.strip() == b'{"type":"result","result":"answer"}'
        finally:
            # A separate POSIX session survives termination of the CLI's process group.
            if os.name == "posix" and (tmp_path / "child").exists():
                os.kill(int((tmp_path / "child").read_text()), signal.SIGTERM)

    asyncio.run(run())
