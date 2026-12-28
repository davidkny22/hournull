# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find the first start of 121214.tmp on we8105desk to the UTC second.

Match the program itself, excluding command lines that only mention it.
Matching process IDs place Security times six hours behind Sysmon UTC.
"""

import datetime
import gzip
import html
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

profile, cache, context = sys.argv[1:]
if profile not in ("default", "windows-security"):
    sys.exit(f"Unknown profile {profile!a}. Use default or windows-security.")


def records(source: str, *words: bytes) -> Iterator[tuple[str, dict[str, str]]]:
    """Yield the raw text and the fields of each Splunk result with every search term.

    Skip lines without a result. Exit when the raw file is missing.
    """
    dataset = "botsv1-winsec" if source == "WinEventLog-Security" else "botsv1"
    path = Path(cache) / dataset / f"botsv1.{source}.json.gz"
    if not path.is_file():
        sys.exit(
            f"The raw file {path} is missing. "
            f"Run hournull datasets fetch botsv1 --profile {profile}."
        )
    with gzip.open(path, "rb") as stream:
        for line in stream:
            if all(word in line for word in words):
                result = json.loads(line).get("result")
                if result:
                    yield result["_raw"], result


SYSMON = "XmlWinEventLog-Microsoft-Windows-Sysmon-Operational"


def required(pattern: str, raw: str) -> re.Match[str]:
    """Return the first match of a pattern. Exit when the record has none."""
    found = re.search(pattern, raw)
    if not found:
        sys.exit(
            f"A record lacks the required field matching {pattern!a}. "
            f"Run hournull datasets fetch botsv1 --profile {profile} to check the raw files."
        )
    return found


def sysmon_fields(raw: str) -> dict[str, str]:
    """Return the named data of a Sysmon event, its ID and its short computer name.

    Exit when the ID or the computer name is missing.
    """
    fields = {k: html.unescape(v) for k, v in re.findall(r"<Data Name='([^']*)'>([^<]*)", raw)}
    fields["id"] = required(r"<EventID>(\d+)<", raw).group(1)
    fields["computer"] = required(r"<Computer>([^<]*)<", raw).group(1).split(".")[0].lower()
    return fields


SECURITY = "WinEventLog-Security"


def value(name: str, raw: str) -> str:
    """Return the first value after a field name in a Security record, or empty text."""
    found = re.search(r"(?m)^[ \t]*" + re.escape(name) + r":[ \t]*([^\r\n]*)", raw)
    return found.group(1).strip() if found else ""


def computer(raw: str) -> str:
    """Return the short computer name of a Security record in lower case, or exit."""
    return required(r"ComputerName=([^\s.]+)", raw).group(1).lower()


NAME = "121214.tmp"
starts: list[datetime.datetime] = []
for raw, _ in records(SYSMON, b"121214.tmp", b"<EventID>1<"):
    f = sysmon_fields(raw)
    if (
        f["id"] == "1"
        and f["computer"] == "we8105desk"
        and f["Image"].lower().endswith("\\" + NAME)
    ):
        when = datetime.datetime.fromisoformat(f["UtcTime"])
        starts.append(when.replace(microsecond=0))
if profile == "windows-security":
    for raw, _ in records(SECURITY, b"121214.tmp"):
        if (
            "EventCode=4688" in raw
            and computer(raw) == "we8105desk"
            and value("New Process Name", raw).lower().endswith("\\" + NAME)
        ):
            local = datetime.datetime.strptime(raw[:19], "%m/%d/%Y %H:%M:%S")
            when = local + datetime.timedelta(hours=6)
            starts.append(when)

print(json.dumps(min(starts).strftime("%Y-%m-%dT%H:%M:%SZ") if starts else "unanswerable"))
