# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find file servers used during the outbreak on 24 August 2016.

Use the interval from the first 121214.tmp start to the end of its copy osk.exe.
Match mapped shares to connections on file-sharing ports or use direct Security
records of non-system shares. Matching activity places the workstation registry
six hours and the server Security log seven hours behind Sysmon UTC.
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


SECURITY = "WinEventLog-Security"


def value(name: str, raw: str) -> str:
    """Return the first value after a field name in a Security record, or empty text."""
    found = re.search(r"(?m)^[ \t]*" + re.escape(name) + r":[ \t]*([^\r\n]*)", raw)
    return found.group(1).strip() if found else ""


def computer(raw: str) -> str:
    """Return the short computer name of a Security record in lower case, or exit."""
    return required(r"ComputerName=([^\s.]+)", raw).group(1).lower()


# Sysmon identifies this address as the workstation on the incident date.
DESK = "192.168.250.100"

START = datetime.datetime(2016, 8, 24, 16, 48, 21)
END = datetime.datetime(2016, 8, 24, 17, 15, 29)


connected: set[str] = set()
address_of: dict[str, set[str]] = {}
mapped: set[str] = set()
for raw, _ in records(SYSMON, b"<EventID>3<", b"2016-08-24"):
    f = sysmon_fields(raw)
    if f["Initiated"] == "true" and re.match(r"192\.168\.250\.\d+$", f["SourceIp"]):
        address_of.setdefault(f["computer"], set()).add(f["SourceIp"])
    if (
        f["computer"] == "we8105desk"
        and f["Initiated"] == "true"
        and f["DestinationPort"] in ("445", "139")
        and START <= datetime.datetime.fromisoformat(f["UtcTime"]) <= END
    ):
        connected.add(f["DestinationIp"])
for raw, wrapper in records("winregistry", b"we8105desk", b"mountpoints2"):
    mapping = re.search(r'key_path="[^"]*\\mountpoints2\\##([^#"\\]+)#([^"\\]+)', raw)
    when = datetime.datetime.strptime(raw[:19], "%m/%d/%Y %H:%M:%S") + datetime.timedelta(hours=6)
    if mapping and wrapper["host"].lower() == "we8105desk" and START <= when <= END:
        mapped.add(mapping[1])
servers = mapped & connected
if profile == "windows-security":
    for raw, _ in records(SECURITY, DESK.encode(), b"08/24/2016"):
        if not re.search(r"EventCode=(5140|5145)\b", raw) or value("Source Address", raw) != DESK:
            continue
        share, name = value("Share Name", raw).split("\\")[-1], computer(raw)
        account = value("Account Name", raw).lower()
        # Exclude the server opening its own share.
        if share.lower() in ("ipc$", "admin$", "c$", "sysvol", "netlogon") or account == name + "$":
            continue
        when = datetime.datetime.strptime(raw[:19], "%m/%d/%Y %H:%M:%S") + datetime.timedelta(
            hours=7
        )
        if START <= when <= END:
            servers |= address_of.get(name, {"address of " + name + " unknown"})
print(json.dumps(sorted(servers) or "unanswerable"))
