# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Find the workstation's IPv4 addresses on 24 August 2016.

Use connections it initiated and machine-account logons or shares on other
hosts. Exclude loopback, unspecified and link-local addresses. The workstation
activity falls on the same day in Sysmon UTC and Security local time.
"""

import gzip
import html
import ipaddress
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


found: set[str] = set()


def keep(address: str) -> None:
    """Add an IPv4 address unless it is loopback, unspecified or link-local."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return
    if ip.version == 4 and not (ip.is_loopback or ip.is_unspecified or ip.is_link_local):
        found.add(address)


for raw, _ in records(SYSMON, b"<EventID>3<", b"we8105desk"):
    f = sysmon_fields(raw)
    if (
        f["id"] == "3"
        and f["computer"] == "we8105desk"
        and f["Initiated"] == "true"
        and f["UtcTime"].startswith("2016-08-24")
    ):
        keep(f["SourceIp"])

if profile == "windows-security":
    for raw, _ in records(SECURITY, b"WE8105DESK$"):
        if (
            raw.startswith("08/24/2016")
            and computer(raw) != "we8105desk"
            and re.search(r"EventCode=(4624|5140)\b", raw)
            and re.search(r"Account Name:\s*WE8105DESK\$", raw)
        ):
            keep(value("Source Address", raw) or value("Source Network Address", raw))

print(json.dumps(sorted(found)))
