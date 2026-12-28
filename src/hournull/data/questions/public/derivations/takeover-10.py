# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Look for downloads by outside accounts granted access through a bucket policy."""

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
            event["_file"] = path.name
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


def principals(statement: Event) -> list[str]:
    """Return the AWS principals of a policy statement as a list."""
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        principal = principal.get("AWS", [])
    return [principal] if isinstance(principal, str) else list(principal or [])


def account(principal: str) -> str:
    """Return the account number of an ARN. Return any other principal unchanged."""
    # The fifth field of an ARN identifies the account.
    return principal.split(":")[4] if principal.startswith("arn:") else principal


own = {r["recipientAccountId"] for r in records}
opened: dict[str, set[str]] = {}
for r in named("s3", "PutBucketPolicy"):
    params = r["requestParameters"]
    statements = params["bucketPolicy"]["Statement"]
    for statement in statements if isinstance(statements, list) else [statements]:
        outside = {account(p) for p in principals(statement)} - own
        if ok(r) and statement["Effect"] == "Allow" and outside:
            opened.setdefault(params["bucketName"], set()).update(outside)

# A policy alone cannot show which objects an outside account read.
for r in named("s3", "GetObject", "SelectObjectContent"):
    bucket = (r["requestParameters"] or {}).get("bucketName")
    if ok(r) and bucket in opened and r["userIdentity"].get("accountId") in opened[bucket]:
        sys.exit(
            f"The logs may show a download after all. Check {r['_file']!a} at {r['eventTime']!a}."
        )
print(json.dumps("unanswerable"))
