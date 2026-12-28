# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Look for the sender of a phishing message in every raw file of the profile.

An address alone does not identify a sender. Skip every record that names the
scanner's address, because it belongs to the attack itself. Report the export
time with its offset.
"""

import gzip
import json
import re
import sys
from pathlib import Path

profile, cache, context = sys.argv[1:]
if profile not in ("default", "windows-security"):
    sys.exit(f"Unknown profile {profile!a}. Use default or windows-security.")


sources = [
    "fgt_event",
    "fgt_utm",
    "iis",
    "stream-dns",
    "stream-http",
    "suricata",
    "WinEventLog-Application",
    "WinEventLog-System",
    "winregistry",
    "XmlWinEventLog-Microsoft-Windows-Sysmon-Operational",
]
files = {Path(cache) / "botsv1" / f"botsv1.{source}.json.gz" for source in sources}
files.update((Path(cache) / "botsv1").glob("*.json.gz"))
if profile == "windows-security":
    security = Path(cache) / "botsv1-winsec"
    files.add(security / "botsv1.WinEventLog-Security.json.gz")
    files.update(security.glob("*.json.gz"))

SCANNER = b"40.80.148.42"
AT = rb"(?:@|%40|&#64;)"
ADDRESS = re.compile(
    rb"[A-Za-z0-9][A-Za-z0-9._+-]{0,60}"
    + AT
    + rb"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,10}\b"
)
SENDER = re.compile(
    rb"(?:MAIL FROM|mail_from|sender|\bfrom)\W{1,8}(" + ADDRESS.pattern + rb")", re.I
)

for path in sorted(files):
    if not path.is_file():
        sys.exit(
            f"The raw file {path} is missing. "
            f"Run hournull datasets fetch botsv1 --profile {profile}."
        )
    with gzip.open(path, "rb") as stream:
        for line in stream:
            start = line.find(b'"_raw":')
            if start < 0:
                continue
            raw = line[start:]
            if (
                (b"@" in raw or b"%40" in raw or b"&#64;" in raw)
                and SCANNER not in raw
                and SENDER.search(raw)
            ):
                when = json.loads(line)["result"].get("_time", "unknown time")
                sys.exit(
                    "The logs may name a sender after all. "
                    f"Check the record in {path.name} at {when!a}."
                )
print(json.dumps("unanswerable"))
