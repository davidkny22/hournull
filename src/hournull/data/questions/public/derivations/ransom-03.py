# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find the first DNS name linked to a suspicious connection on 24 August 2016.

Match DNS answers to destinations contacted by script hosts or programs in
AppData. Exclude reverse lookups and single labels. Suricata saw requests
before Stream did. Convert its offset to UTC before comparing timestamps.
"""

import datetime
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


def utc(text: str) -> datetime.datetime:
    """Convert an ISO 8601 timestamp to UTC. Raise ValueError if it is invalid."""
    text = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", text.replace("Z", "+00:00"))
    return datetime.datetime.fromisoformat(text).astimezone(datetime.UTC)


# Sysmon identifies this address as the workstation on the incident date.
DESK = "192.168.250.100"


def as_list(item: str | list[str] | None) -> list[str]:
    """Return a list unchanged, a nonempty string as a list, or [] for None or empty text."""
    return item if isinstance(item, list) else [item] if item else []


contacted: set[str] = set()
for raw, _ in records(SYSMON, b"<EventID>3<", b"we8105desk"):
    f = sysmon_fields(raw)
    if (
        f["computer"] == "we8105desk"
        and f["UtcTime"].startswith("2016-08-24")
        and f["Initiated"] == "true"
        and not f["DestinationIp"].startswith("127.")
        and re.search(r"(?i)\\[wc]script\.exe$|\\appdata\\", f["Image"])
    ):
        contacted.add(f["DestinationIp"])
first: dict[str, datetime.datetime] = {}
answers: dict[str, set[str]] = {}


def saw(name: str, when: datetime.datetime, addresses: list[str]) -> None:
    """Keep the earliest time and all addresses for a name on the incident date.

    Skip single labels and IPv4 reverse lookups.
    """
    name = name.lower().rstrip(".")
    if (
        name.endswith("in-addr.arpa")
        or "." not in name
        or when.date() != datetime.date(2016, 8, 24)
    ):
        return
    first[name] = min(first.get(name, when), when)
    answers.setdefault(name, set()).update(addresses)


for raw, _ in records("stream-dns", b"2016-08-24T", DESK.encode()):
    d = json.loads(raw)
    if d.get("src_ip") == DESK and d.get("dest_port") == 53:
        for name in as_list(d.get("query")) + as_list(d.get("name")):
            saw(str(name), utc(d["timestamp"]), as_list(d.get("host_addr")))
for raw, _ in records("suricata", b"2016-08-24T", b"rrname", DESK.encode()):
    d = json.loads(raw)
    if (
        d.get("event_type") == "dns"
        and DESK in (d["src_ip"], d["dest_ip"])
        and 53 in (d.get("src_port"), d.get("dest_port"))
    ):
        saw(d["dns"].get("rrname", ""), utc(d["timestamp"]), as_list(d["dns"].get("rdata")))


bad = sorted((first[n], n) for n in first if answers[n] & contacted)
print(json.dumps([bad[0][1]] if bad else "unanswerable"))
