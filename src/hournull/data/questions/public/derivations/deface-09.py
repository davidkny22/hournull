# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Trace successful site responses through IIS to the service owner.

The service owner is the person responsible for the responding host. Ignore
owners of dependencies and authors of changes.
"""

import gzip
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path

import yaml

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


def field(raw: str, name: str) -> str:
    """Return a Stream field as text, or empty text when the record lacks it.

    Use the first value of a list. Binary content can make the whole body invalid JSON.
    """
    found = re.search('"' + name + r'":("(?:[^"\\]|\\.)*"|\[.*?\]|[^,}]*)', raw)
    if not found:
        return ""
    try:
        value = json.loads(found[1], strict=False)
    except ValueError:
        value = found[1].strip('"')
    return str(value[0] if isinstance(value, list) and value else value)


answered: set[str] = set()
for raw, _ in records("stream-http"):
    if field(raw, "site") == SITE and field(raw, "status") == "200":
        answered.add(field(raw, "dest_ip"))
computers: set[str] = set()
for raw, result in records("iis"):
    parts = raw.split(" ")
    if len(parts) > 2 and parts[2] in answered:
        computers.add(result["host"])
owners = yaml.safe_load(Path(context).read_text(encoding="utf-8"))
services = [s for s in owners["services"] if set(s["hosts"]) & computers]
if {a["host"] for a in owners["assets"] if a.get("ip") in answered} != computers:
    sys.exit(
        f"The IIS hosts and the assets in {context} disagree. "
        "Correct the web server's host and ip there."
    )
print(json.dumps(sorted({s["owner"] for s in services})))
