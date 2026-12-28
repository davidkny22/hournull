# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Look for an approval and a payment term in the same record, regardless of case.

A ransomware alert alone cannot establish payment. Report the original Splunk
time with its offset so a reviewer can find any possible approval.
"""

import gzip
import json
import sys
from pathlib import Path

import yaml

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


terms = (b"ransom", b"bitcoin", b"payment")


def possible_approval(text: str) -> bool:
    """Return whether the text holds "approv" and a payment term, regardless of case."""
    lower = text.lower()
    return "approv" in lower and any(term.decode() in lower for term in terms)


for path in sorted(files):
    if not path.is_file():
        sys.exit(
            f"The raw file {path} is missing. "
            f"Run hournull datasets fetch botsv1 --profile {profile}."
        )
    with gzip.open(path, "rb") as stream:
        for line in stream:
            lower = line.lower()
            if b"approv" not in lower and not any(term in lower for term in terms):
                continue
            result = json.loads(line).get("result")
            if result and possible_approval(result["_raw"]):
                when = result.get("_time", "unknown time")
                sys.exit(
                    "The logs may show an approval after all. "
                    f"Check the record in {path.name} at {when!a}."
                )

# Search the complete context as well. Change records carry their own times.
text = Path(context).read_text(encoding="utf-8")
if possible_approval(text):
    for change in yaml.safe_load(text)["changes"]:
        if possible_approval(str(change)):
            sys.exit(
                f"A change may be an approval. Check the entry of {change['time']!a} in {context}."
            )
    sys.exit(f"The context may mention a payment approval. Search {context} for 'approv'.")
print(json.dumps("unanswerable"))
