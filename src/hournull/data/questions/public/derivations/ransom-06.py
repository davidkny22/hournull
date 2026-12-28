# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Count distinct .txt paths changed under Bob Smith's incident profile.

Match every program with the SHA256 of 121214.tmp. Sysmon event 2 records
creation-time changes. Security can also show writes, appends or deletions.
Compare paths without regard to case.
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


PROFILE = "c:\\users\\bob.smith.waynecorpinc\\"


hashes: set[str] = set()
images: dict[str, set[str]] = {}
changes: list[tuple[str, str]] = []
for raw, _ in records(SYSMON, b"we8105desk"):
    f = sysmon_fields(raw)
    if f["computer"] != "we8105desk":
        continue
    if f["id"] == "1":
        sha = required(r"SHA256=(\w+)", f["Hashes"]).group(1)
        images.setdefault(f["Image"].lower(), set()).add(sha)
        if f["Image"].lower().endswith("\\121214.tmp"):
            hashes.add(sha)
    elif f["id"] == "2":
        changes.append((f["Image"].lower(), f["TargetFilename"].lower()))
malware = {image for image, shas in images.items() if shas & hashes}


files = {
    target
    for image, target in changes
    if image in malware and target.startswith(PROFILE) and target.endswith(".txt")
}
if profile == "windows-security":
    for raw, _ in records(SECURITY, b"we8105desk", b"bob.smith"):
        if computer(raw) == "we8105desk" and re.search(r"EventCode=(4663|4660)\b", raw):
            target = value("Object Name", raw).lower()
            if (
                value("Process Name", raw).lower() in malware
                and target.startswith(PROFILE)
                and target.endswith(".txt")
                and re.search(r"WriteData|AppendData|DELETE", raw)
            ):
                files.add(target)
print(json.dumps(len(files)))
