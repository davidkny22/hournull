# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read the volume name Windows assigned to a USB disk on we8105desk.

Use the registry FriendlyName value. The device path identifies the hardware
model and can also name a reader without a mounted volume.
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


names: set[str] = set()
for raw, wrapper in records("winregistry", b"we8105desk"):
    key = re.search(r'(?m)^key_path="(.*?)"\s*$', raw)
    data = re.search(r'(?m)^data="(.*?)"\s*$', raw)
    if not key or not data or wrapper["host"].lower() != "we8105desk":
        continue
    path = key.group(1).lower()
    if (
        "usbstor#disk" in path
        and path.endswith("\\friendlyname")
        and 'registry_type="SetValue"' in raw
    ):
        names.add(data.group(1))
print(json.dumps(sorted(names)))
