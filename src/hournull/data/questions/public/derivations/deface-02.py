# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find addresses that tried many different administrator passwords."""

import gzip
import json
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import parse_qs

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


def login_attempts() -> list[dict[str, str]]:
    """Return password submissions to the site's Joomla administrator form, oldest first."""
    found = []
    for raw, _ in records("stream-http"):
        if "passwd=" not in raw or field(raw, "http_method") != "POST":
            continue
        if (
            field(raw, "site") != SITE
            or field(raw, "uri_path") != "/joomla/administrator/index.php"
        ):
            continue
        form = parse_qs(field(raw, "form_data"), keep_blank_values=True)
        if (
            form.get("option") == ["com_login"]
            and form.get("task") == ["login"]
            and "passwd" in form
        ):
            found.append(
                {
                    "password": form["passwd"][0],
                    "address": field(raw, "src_ip"),
                    "cookie": field(raw, "cookie"),
                    "start": field(raw, "timestamp"),
                }
            )
    return sorted(found, key=lambda attempt: attempt["start"])


attempts = login_attempts()

# Ten distinct passwords from one address qualify as repeated guessing.
tried: dict[str, set[str]] = {}
for attempt in attempts:
    tried.setdefault(attempt["address"], set()).add(attempt["password"])
guessers = {a for a in tried if len(tried[a]) >= 10}
print(json.dumps(sorted(guessers)))
