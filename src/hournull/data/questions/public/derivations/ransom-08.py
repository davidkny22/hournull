# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Look for 121214.tmp on any computer other than we8105desk across all dates.

Use Sysmon image paths and starts of copies with the same SHA256. Also check
Security process starts. A command line alone does not show execution.
"""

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

    For Security records, keep lines that contain "121214." or a Unicode escape.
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
            # Skip unrelated process starts before decoding a large Security export.
            # Keep Unicode escapes because they can encode part of the file name.
            if source == SECURITY and b"121214." not in line and b"\\u" not in line:
                continue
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
computers: set[str] = set()
hashes: set[str] = set()
by_hash: dict[str, set[str]] = {}
for raw, _ in records(SYSMON):
    start = "<EventID>1<" in raw
    if not start and NAME not in raw.lower():
        continue
    f = sysmon_fields(raw)
    if start:
        sha = required(r"SHA256=(\w+)", f["Hashes"]).group(1)
        by_hash.setdefault(sha, set()).add(f["computer"])
    if f.get("Image", "").lower().endswith("\\" + NAME):
        computers.add(f["computer"])
        if start:
            hashes.add(sha)

for digest in hashes:
    computers.update(by_hash[digest])
if profile == "windows-security":
    for raw, _ in records(SECURITY, b'"EventCode":"4688"'):
        if value("New Process Name", raw).lower().endswith("\\" + NAME):
            computers.add(computer(raw))
print(json.dumps(bool(computers - {"we8105desk"})))
