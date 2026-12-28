# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Match a firewall upload to a later Sysmon process start on the IIS host.

Require both the file name and SHA256. A command line can mention a file
without running it. The capture places the firewall six hours behind UTC.
Sysmon SystemTime already uses UTC.
"""

import gzip
import json
import re
import sys
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

profile, cache, context = sys.argv[1:]
if profile not in ("default", "windows-security"):
    sys.exit(f"Unknown profile {profile!a}. Use default or windows-security.")


def records(source: str, *words: bytes) -> Iterator[tuple[str, dict[str, str]]]:
    """Yield the raw text and the fields of each Splunk result with every search term.

    Skip repeated records and lines without a result. Exit when the raw file is missing.
    """
    dataset = "botsv1-winsec" if source == "WinEventLog-Security" else "botsv1"
    path = Path(cache) / dataset / f"botsv1.{source}.json.gz"
    if not path.is_file():
        sys.exit(
            f"The raw file {path} is missing. "
            f"Run hournull datasets fetch botsv1 --profile {profile}."
        )
    # Repeated capture text describes a single request.
    seen: set[int] = set()
    with gzip.open(path, "rb") as stream:
        for line in stream:
            if all(word in line for word in words):
                result = json.loads(line).get("result")
                if result and hash(result["_raw"]) not in seen:
                    seen.add(hash(result["_raw"]))
                    yield result["_raw"], result


SITE = "imreallynotbatman.com"


def required(pattern: str, raw: str) -> re.Match[str]:
    """Return the first match of a pattern. Exit when the record has none."""
    found = re.search(pattern, raw)
    if not found:
        sys.exit(
            f"A record lacks the required field matching {pattern!a}. "
            f"Run hournull datasets fetch botsv1 --profile {profile} to check the raw files."
        )
    return found


uploads = []
for raw, _ in records("fgt_utm"):
    if "subtype=virus" in raw and f"http://{SITE}/" in raw:
        when = datetime.strptime(
            " ".join(required(r"date=(\S+) time=(\S+)", raw).groups()), "%Y-%m-%d %H:%M:%S"
        )
        uploads.append(
            {
                "name": required(r'filename="([^"]+)"', raw)[1],
                "server": required(r"dstip=(\S+)", raw)[1],
                "sha256": required(r'analyticscksum="(\w+)"', raw)[1].upper(),
                "utc": (when + timedelta(hours=6)).isoformat(),
            }
        )
server_names = {
    result["host"]
    for raw, result in records("iis")
    if raw.split(" ")[2] in {u["server"] for u in uploads}
}

ran = False
for raw, _ in records("XmlWinEventLog-Microsoft-Windows-Sysmon-Operational"):
    if "<EventID>1</EventID>" not in raw:
        continue
    computer = required(r"<Computer>([^<.]+)", raw)[1]
    image = required(r"<Data Name='Image'>([^<]*)", raw)[1]
    started = required(r"SystemTime='([^']+)'", raw)[1]
    for upload in uploads:
        if (
            computer in server_names
            and image.split("\\")[-1] == upload["name"]
            and "SHA256=" + upload["sha256"] in raw
            and started > upload["utc"]
        ):
            ran = True

if not uploads:
    sys.exit(
        "No firewall virus record names a program uploaded to the site. "
        "Run hournull datasets fetch botsv1 to check the raw files."
    )
print(json.dumps(ran))
