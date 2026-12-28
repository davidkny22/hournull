# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Inject a clock, crash or fault only into the selected child command."""

import os
from datetime import datetime

fault = os.getenv("HOURNULL_TEST_FAULT")
if "POLL_AT" in os.environ:
    from hournull.intake import journal, opensearch, watch
    from hournull.intake.opensearch.poll import Pending

    watch.now = lambda: datetime.fromisoformat(os.environ["POLL_AT"])
    if side := os.getenv("STOP_AT"):
        append = journal.append

        def interrupt(root, record):
            if side == "after":
                append(root, record)
            print(side, "closing" if record["finished"] else "open", flush=True)
            os._exit(77)

        journal.append = interrupt

    if fault == "counts_only":
        read = Pending.read

        def changed_count(self, pit, minute, total, known):
            if total != known:
                read(self, pit, minute, total, known)

        Pending.read = changed_count
    if fault == "disconnect_source":
        opensearch.run = lambda *args, **kwargs: 0

if fault == "disconnect_report":
    from hournull.cli import report

    report.write_reports = lambda folder: None

if fault == "obsolete":
    import hournull.report as renderer

    content = renderer.content

    def stale(data):
        for run in data["runs"]:
            run["tool_calls"] = run["old_calls"]
        return content(data)

    renderer.content = stale
