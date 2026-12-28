# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find an image the server fetched before serving it at an existing path.

Use the source address to identify outbound requests. Match the content length
only if every earlier image at that path differed in size. Compare UTC capture
timestamps and omit the port from the host name.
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


fetched: list[dict[str, str]] = []
served: list[dict[str, str]] = []
servers: set[str] = set()
for raw, _ in records("stream-http"):
    size = field(raw, "http_content_length")
    entry = {
        "host": field(raw, "site").split(":")[0],
        "path": field(raw, "uri_path"),
        "size": size,
        "from": field(raw, "src_ip"),
        "start": field(raw, "timestamp"),
    }
    if entry["host"] == SITE and field(raw, "dest_port") == "80":
        servers.add(field(raw, "dest_ip"))
    if field(raw, "http_content_type").startswith("image/") and size:
        (served if entry["host"] == SITE else fetched).append(entry)

hosts: set[str] = set()
for image in sorted(fetched, key=lambda e: e["start"]):
    if image["from"] not in servers:
        continue
    for after in served:
        if after["size"] != image["size"] or after["start"] < image["start"]:
            continue
        before = [e for e in served if e["path"] == after["path"] and e["start"] < image["start"]]
        if before and all(e["size"] != image["size"] for e in before):
            hosts.add(image["host"])
print(json.dumps(sorted(hosts)))
