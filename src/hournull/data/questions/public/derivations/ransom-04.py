# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find a Windows program in the workstation's HTTP downloads on 24 August UTC.

Check the DOS stub under every single-byte XOR mask, including zero. The
declared content type can describe an image even when the body holds code.
"""

import gzip
import json
import re
import sys
import urllib.parse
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


# Sysmon identifies this address as the workstation on the incident date.
DESK = "192.168.250.100"

MARK = "This program cannot be run in DOS mode"


def xor_key(body: str) -> int | None:
    """Return the byte that reveals the DOS stub, if present."""
    for key in range(256):
        if "".join(chr(ord(c) ^ key) for c in MARK) in body:
            return key
    return None


names: set[str] = set()
for raw, _ in records("stream-http", b"2016-08-24T", DESK.encode()):
    try:
        d = json.loads(raw)
    except ValueError:  # Some pages contain invalid escapes.
        d = json.loads(
            re.sub(
                r'\\(u[0-9a-fA-F]{4}|["\\/bfnrt])|\\',
                lambda m: m.group(0) if m.group(1) else r"\\",
                raw,
            ),
            strict=False,
        )
    if d.get("src_ip") != DESK or not d.get("dest_content"):
        continue
    key = xor_key(str(d["dest_content"]))
    name = urllib.parse.unquote(d.get("uri_path") or "").rsplit("/", 1)[-1]

    if key is not None:
        names.add(name)
print(json.dumps(sorted(names) or "unanswerable"))
