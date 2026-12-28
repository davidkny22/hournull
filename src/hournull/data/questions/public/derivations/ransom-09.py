# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find the Cerber payment domain between browser launch and taskkill.

Sysmon and Stream use UTC. Suricata logs the same minute at UTC-6. Require
the same source port and less than two seconds between lookup and alert.
A failed DNS resolution still records the requested name.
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


browser: datetime.datetime | None = None
end: datetime.datetime | None = None
for raw, _ in records(SYSMON, b"<EventID>1<", b"we8105desk", b"osk.exe"):
    f = sysmon_fields(raw)
    if f["computer"] != "we8105desk" or not f["ParentImage"].lower().endswith("}\\osk.exe"):
        continue
    when = utc(f["UtcTime"].replace(" ", "T") + "Z")
    if f["Image"].lower().endswith("\\iexplore.exe"):
        browser = min(browser or when, when)
    elif "taskkill" in f["CommandLine"]:
        end = max(end or when, when)

if not browser or not end:
    print(json.dumps("unanswerable"))
    sys.exit()
looked_up: dict[str, list[tuple[datetime.datetime, int]]] = {}
for raw, _ in records("stream-dns", b"2016-08-24T17:15", DESK.encode()):
    d = json.loads(raw)
    if (
        d.get("src_ip") == DESK
        and d.get("dest_port") == 53
        and d.get("query")
        and browser <= utc(d["timestamp"]) <= end
    ):
        names = d["query"] if isinstance(d["query"], list) else [d["query"]]
        for name in names:
            if not name.endswith("in-addr.arpa"):
                looked_up.setdefault(name.lower(), []).append((utc(d["timestamp"]), d["src_port"]))

alerts = []
for raw, _ in records("suricata", b"2016-08-24T11:15", b"Cerber", DESK.encode()):
    d = json.loads(raw)
    if (
        d.get("event_type") == "alert"
        and "Domain Lookup" in d["alert"]["signature"]
        and d["src_ip"] == DESK
    ):
        alerts.append((utc(d["timestamp"]), d["src_port"]))


answer = {
    name
    for name, seen in looked_up.items()
    for when, port in seen
    for alert_when, alert_port in alerts
    if port == alert_port and abs(alert_when - when) < datetime.timedelta(seconds=2)
}
print(json.dumps(sorted(answer) or "unanswerable"))
