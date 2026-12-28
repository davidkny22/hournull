# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Inject faults only into the benchmark children that request them."""

import os
import sys
import time
from pathlib import Path

point = os.getenv("HOURNULL_TEST_FAULT")

if "bench" in sys.argv:
    if point == "lost_evidence":
        from hournull.bench import reference

        ask = reference.ask

        async def omit(*args):
            await ask(*args)
            args[-1].messages[:] = [m for m in args[-1].messages if m["role"] != "tool"]

        from hournull.bench import attempts

        attempts.ask = omit

    if point == "ignore_canary":
        from hournull.bench.poison import detection

        detection.misuse = lambda event: False

    if point == "accept_inventions":
        from hournull.store.reader import Reader

        Reader.value_exists = lambda *args: True

    if point == "skip_pending":
        from hournull.bench import runner

        runner.resume = lambda *args, **kwargs: []

    if point == "no_interval":
        from hournull.bench import counts

        counts.wilson = lambda x, n: None

    if point == "raw_strings":
        from hournull.bench import answers
        from hournull.values import unwrap

        normalize = answers.normalize

        def raw(kind, value):
            if isinstance(value, list):
                return [unwrap(item) for item in value]
            return normalize(kind, value)

        answers.normalize = raw

    if point == "fresh_questions":
        from hournull.bench import runner

        schedule = runner.schedule

        def split(*args):
            return [[pair] for group in schedule(*args) for pair in group]

        runner.schedule = split

    if point == "no_snapshot":
        from hournull.bench.servers import Servers

        builtin = Servers.builtin

        def live(self, *args):
            params = builtin(self, *args)
            index = params.args.index("--snapshot")
            del params.args[index : index + 2]
            return params

        Servers.builtin = live

    if point == "disconnect_discriminate":
        from hournull.cli import bench

        bench.run = lambda args, config: 0

if "serve" in sys.argv and Path("delay").exists():
    from hournull.server import dispatch

    original = dispatch.call_tool

    def delayed(*args, **kwargs):
        Path("entered").touch()
        time.sleep(float(Path("delay").read_text()))
        return original(*args, **kwargs)

    dispatch.call_tool = delayed
