# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Identify scanners by path count, tool names and firewall alarms.

Require more than 100 distinct paths on the named site to exclude isolated
requests. A scan addressed only to the server IP does not identify the site.
"""

import gzip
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


def required(pattern: str, raw: str) -> re.Match[str]:
    """Return the first match of a pattern. Exit when the record has none."""
    found = re.search(pattern, raw)
    if not found:
        sys.exit(
            f"A record lacks the required field matching {pattern!a}. "
            f"Run hournull datasets fetch botsv1 --profile {profile} to check the raw files."
        )
    return found


paths: dict[str, set[str]] = {}
tool: set[str] = set()
alarms: set[str] = set()
for raw, _ in records("stream-http"):
    if field(raw, "site") != SITE:
        continue
    address = field(raw, "src_ip")
    paths.setdefault(address, set()).add(field(raw, "uri_path"))
    request = field(raw, "src_headers") + field(raw, "uri") + field(raw, "form_data")
    if re.search("acunetix|nessus|nikto|sqlmap|nmap|openvas|w3af", request, re.I):
        tool.add(address)
for raw, _ in records("fgt_utm"):
    if "subtype=ips" in raw and f'hostname="{SITE}"' in raw and "Scanner" in raw:
        alarms.add(required(r"\bsrcip=(\S+)", raw)[1])
print(json.dumps(sorted(a for a in paths if len(paths[a]) > 100 and a in tool and a in alarms)))
