# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read Splunk header lines and disambiguate repeated Windows message labels."""

import re

from .model import Data


def header(raw: str) -> Data:
    """Return the fields of a Splunk text export.

    LocalTime holds the first line, and Message holds everything after Message=.
    """
    lines = raw.split("\n")
    fields: Data = {"LocalTime": lines[0].rstrip("\r")}
    for i, line in enumerate(lines[1:], 1):
        key, sep, value = line.rstrip("\r").partition("=")
        if key == "Message" and sep:
            fields[key] = "\n".join(lines[i:]).partition("=")[2]
            break
        if not sep or key in fields:
            fields[f"Line{i}"] = line
        else:
            fields[key] = value
    return fields


def labels(message: str, last: str = "") -> dict[str, str]:
    """Return the labels of a message by section, such as Subject.Account Name.

    Leave out a label that repeats within its section. Stop after the label named by last.
    """
    section = ""
    items: dict[str, str] = {}
    repeated = set()
    for line in message.split("\n"):
        key, sep, value = line.strip().partition(":")
        if not sep or len(key) <= 1:
            continue
        if not line[0].isspace() and not value:
            section = key
        else:
            group = section if line[0].isspace() else ""
            label = f"{group}.{key}"
            if label in items:
                repeated.add(label)
            else:
                items[label] = value.strip()
            if key == last:
                break
    for label in repeated:
        del items[label]
    return items


def service(message: str) -> tuple[str | None, str | None]:
    """Return the service that a message names and whether it started or stopped.

    Each is None when the message does not say it.
    """
    match = re.match(r"The (.+) service entered the (running|stopped) state\.", message)
    if match:
        return match[1], "Start" if match[2] == "running" else "Stop"
    change = re.match(r"The start type of the (.+) service was changed from ", message)
    return (change[1], None) if change else (None, None)
