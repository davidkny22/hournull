# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Print whether any request for an instance's administrator password succeeded."""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

Event = dict[str, Any]


def read_events(folder: Path) -> list[Event]:
    """Return each CloudTrail event of a folder once, oldest first.

    CloudTrail can deliver an event more than once. Exit when the folder is missing or
    holds no records.
    """
    events: list[Event] = []
    seen: set[str] = set()
    if not folder.is_dir():
        sys.exit(
            f"The CloudTrail folder {folder} is missing. Run hournull datasets fetch invictus-aws."
        )
    for path in sorted(folder.iterdir()):
        if not path.is_file():
            continue
        for event in json.loads(path.read_text(encoding="utf-8"))["Records"]:
            if event["eventID"] in seen:
                continue
            seen.add(event["eventID"])
            # The trailing Z marks UTC. The export gives whole seconds.
            event["_when"] = datetime.strptime(event["eventTime"], "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=UTC
            )
            events.append(event)
    if not events:
        sys.exit(
            f"No CloudTrail records were found in {folder}. "
            "Run hournull datasets fetch invictus-aws."
        )
    return sorted(events, key=lambda event: event["_when"])


def named(service: str, *names: str) -> list[Event]:
    """Return the events of an AWS service with one of these names, oldest first."""
    return [
        r
        for r in records
        if r["eventSource"] == service + ".amazonaws.com" and r["eventName"] in names
    ]


def ok(r: Event) -> bool:
    """Return whether CloudTrail recorded no error for the event."""
    return not r.get("errorCode") and not r.get("errorMessage")


profile, cache, context = sys.argv[1:]
if profile != "default":
    sys.exit(f"Unknown profile {profile!a}. Use default.")
records = read_events(Path(cache) / "invictus-aws")

tries = named("ec2", "GetPasswordData")
if not tries:
    sys.exit(
        "The logs hold no GetPasswordData event. "
        "Run hournull datasets fetch invictus-aws to check the raw files."
    )
# Either a response payload or the absence of an error indicates success.
print(json.dumps(any(ok(r) or r.get("responseElements") for r in tries)))
