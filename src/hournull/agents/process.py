# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find an agent's program and run it, with every process it starts, within one deadline."""

import asyncio
import contextlib
import os
import shutil
import signal
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic

from hournull.shared_files import retry_permission

from .failures import refusal
from .stream import IsolationError, events

# The launcher waits until Windows has put it in the job.
_GATE = """import subprocess, sys
if __import__('os').read(0, 1) == b'+':
    raise SystemExit(subprocess.call(sys.argv[1:]))
"""


def executable(name: str) -> str:
    """Return the path of a program on PATH, but never one in the working directory.

    On Windows accept only .cmd and .exe files. Raise ValueError if there is none.
    """
    for directory in os.get_exec_path():
        if Path(directory).is_absolute() and Path(directory).resolve() != Path.cwd().resolve():
            found = shutil.which(str(Path(directory) / name))
            if found and (os.name != "nt" or Path(found).suffix.lower() in {".cmd", ".exe"}):
                return found
    raise ValueError(
        f"Could not find {name} on PATH. Install it in a folder other than the working directory."
    )


def version(program: str) -> str:
    """Return what the program prints for --version.

    Raise ValueError if it fails or takes too long.
    """
    return retry_permission(lambda: _probe(program))


def _probe(program: str) -> str:
    with TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=1) as pool:
        probe = launch([program, "--version"], Path(folder), "", monotonic() + 15)
        raw, code, expired = pool.submit(asyncio.run, probe).result(timeout=25)
    if code or expired:
        raise ValueError(
            f"{program} could not report its version. Run it with --version by hand to see why."
        )
    return raw.decode().strip()


async def launch(
    argv: list[str],
    cwd: Path,
    prompt: str,
    deadline: float,
    environment: dict[str, str] | None = None,
    *,
    closing: tuple[str, ...] = (),
) -> tuple[bytes, int, bool]:
    """Run a program with the prompt as its input. Return its output, exit code and expiry.

    Expiry is True if the deadline, a time.monotonic() value, passed first. An event whose type is
    in closing ends the output, and the program gets five more seconds to exit. End its process
    group, or its process tree on Windows, before returning. If closing is set and the program ended
    without an event, raise ProviderRefusal or IsolationError.
    """
    windows = sys.platform == "win32"
    if windows:
        if Path(argv[0]).suffix.lower() == ".cmd" and any(
            any(c in arg for c in "&|<>^%!\r\n") for arg in argv
        ):
            raise ValueError(
                "Windows cannot safely pass & | < > ^ % ! or a line break to a .cmd file. "
                "Take them out of --model, --server and the folder names, "
                "or install the agent as an .exe file."
            )
        argv = [sys.executable, "-I", "-c", _GATE, *argv]
    with TemporaryFile() as problems, TemporaryFile() as source:
        source.write(prompt.encode())
        source.seek(0)
        # The Windows launcher reads one byte directly before passing stdin on.
        process = await asyncio.create_subprocess_exec(
            *argv,
            cwd=cwd,
            env={**os.environ, **environment} if environment else None,
            stdin=asyncio.subprocess.PIPE if windows else source,
            stdout=asyncio.subprocess.PIPE,
            stderr=problems,
            start_new_session=not windows,
        )
        raw = bytearray()
        start = 0
        sealed = False

        def capture(chunk: bytes) -> None:
            nonlocal start, sealed
            if sealed:
                return
            end = len(raw)
            raw.extend(chunk)
            if not closing:
                return
            newline = raw.rfind(b"\n", end)
            if newline < 0:
                return
            for line in raw[start : newline + 1].splitlines(keepends=True):
                start += len(line)
                if any(row["type"] in closing for row in events(bytes(line))):
                    del raw[start:]
                    sealed = True
                    return

        job = None
        closed = False
        expired = False
        try:
            if sys.platform == "win32":
                from .windows import attach

                job = attach(process.pid)
            try:
                async with asyncio.timeout(max(0, deadline - monotonic())) as timer:
                    if process.stdin:
                        with contextlib.suppress(ConnectionError):
                            process.stdin.write(b"+" + prompt.encode())
                            await process.stdin.drain()
                        process.stdin.close()
                    if process.stdout is None:
                        raise IsolationError("The agent has no output stream.")
                    # Read chunks so a large tool result need not fit a pipe's line limit.
                    while chunk := await process.stdout.read(64 * 1024):
                        received = monotonic()
                        capture(chunk)
                        if sealed and not closed:
                            if received > deadline:
                                expired = True
                                break
                            closed = True
                            # Allow the CLI to save the session after its closing event.
                            timer.reschedule(asyncio.get_running_loop().time() + 5)
                    if not expired:
                        await process.wait()
            except TimeoutError:
                expired = not closed
        finally:
            if job is not None:
                job()
            elif sys.platform != "win32":
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
            elif process.returncode is None:
                process.kill()
            # Bound cleanup if the operating system fails to reap a terminated process.
            try:
                async with asyncio.timeout(5):
                    # A full pipe can keep wait() pending even after termination.
                    if process.stdout:
                        while chunk := await process.stdout.read(64 * 1024):
                            capture(chunk)
                    await process.wait()
            except TimeoutError:
                # A detached child can keep stdout open. asyncio.Process exposes
                # no public close method for its read pipe.
                if (transport := getattr(process, "_transport", None)) is not None:
                    transport.close()
                # A cleanup timeout cannot invalidate an answer already received.
                if not closed:
                    raise
        code = process.returncode or 0
        if closing and not expired and not events(bytes(raw)):
            problems.seek(0)
            refusal(problems.read().decode(errors="replace") + "\n" + raw.decode(errors="replace"))
            name = Path(argv[4] if windows else argv[0]).stem
            raise IsolationError(f"{name} exited with code {code}. Run it once by hand to see why.")
        return bytes(raw), 0 if closed else code, expired
