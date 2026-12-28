# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Control crash points only in command processes launched by these tests."""

import os
import sys
from threading import Timer

from hournull.intake import journal, watch
from hournull.store import compaction, writer

point = os.environ["TEST_POINT"]


def pause(label):
    """Print the label and return the next line of input.

    End the process if no line arrives within TEST_TIMEOUT seconds.
    """
    print(label, flush=True)
    timer = Timer(float(os.environ["TEST_TIMEOUT"]), os._exit, args=(1,))
    timer.start()
    try:
        return sys.stdin.readline().strip()
    finally:
        timer.cancel()


def crash():
    """End the process at once, without any cleanup."""
    print(point, flush=True)
    # A distinct exit code separates a planted crash from a command error.
    os._exit(77)


if point.startswith(("fail_", "crash_")):
    write = journal._write

    def interrupt(stream, data):
        if stream.tell() == 0:
            return write(stream, data)
        journal._write = write
        write(stream, data if point.endswith("_complete") else data[: len(data) // 2])
        if point.startswith("crash_"):
            crash()
        print(point, flush=True)
        raise OSError

    journal._write = interrupt

if point == "compact":
    compaction.remove = lambda *args, **kwargs: crash()

if point in ("watch", "rotate", "path", "fail_complete", "fail_partial"):
    report = watch.report
    observed = set()

    def checkpoint(job, paths, seen=None):
        """Report as usual, then pause once the files the test waits for have been read."""
        failed = report(job, paths, seen)
        if not paths or (point.startswith("fail_") and paths[0].name == "prior"):
            return failed
        if point in ("rotate", "path"):
            observed.update(path.name for path in paths)
            if {"original", "growing"} <= observed:
                print("originals ready", flush=True)
                observed.clear()
                return failed
            if not {"renamed", "copy", "compressed", "growing"} <= observed:
                return failed
        if (
            pause("rotation complete" if point in ("rotate", "path") else "poll complete")
            != "retry"
        ):
            raise KeyboardInterrupt
        return failed

    watch.report = checkpoint

if point in ("publish", "unfinished", "disconnect_publish"):
    seal = writer.seal

    def staging(path):
        size = seal(path)
        if path.name.startswith("merged-"):
            pause("merge staged")
        else:
            if point == "unfinished":
                path.with_suffix("").write_bytes(path.read_bytes()[: size // 2])
            pause("part staged")
        return size

    writer.seal = staging
    remove = compaction.remove

    def retire(*args, **kwargs):
        compaction.remove = remove
        pause("merge visible")
        return remove(*args, **kwargs)

    compaction.remove = retire


if point == "path":
    from hashlib import sha256

    from hournull.intake import importing
    from hournull.intake.batch import Importer
    from hournull.intake.contents import Identity

    def by_path(path):
        return Identity(sha256(os.fsencode(path)).hexdigest(), len(os.fsencode(path)))

    def identify(path, known, **kwargs):
        key = by_path(path)
        return key, "This file was already read." if key in known.files else ""

    read = Importer.read

    def read_by_path(self, report, *args):
        read(self, report, *args)
        return by_path(report.path)

    importing.capture = identify
    Importer.read = read_by_path

if point == "disconnect_intake":
    watch.ingest = lambda job, paths: []

if point == "disconnect_publish":
    writer.publish = lambda root, staged: None
