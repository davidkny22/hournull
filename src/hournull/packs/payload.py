# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read named columns and Windows event fields from text."""

import re
from xml.parsers import expat

from .model import Data
from .pairs import kv


def _refuse_doctype(*args: object) -> None:
    raise ValueError("An event cannot declare a document type.")


def xml_event(line: str) -> Data | None:
    """Return the values of a Windows event by dotted path, or None when the XML is invalid.

    Data elements go under their Name, or a number when they have none. A repeated path gets a
    numbered suffix.
    """
    fields: Data = {}
    counts: dict[str, int] = {}
    elements: list[str] = []
    content: list[str] = []
    unnamed = 0

    def keep(path: str, value: str) -> None:
        if path not in fields:
            fields[path] = value
            return
        index = counts.get(path, 1)
        key = f"{path}.{index}"
        while key in fields:
            index += 1
            key = f"{path}.{index}"
        fields[key] = value
        counts[path] = index + 1

    def flush() -> None:
        if content and elements:
            keep(".".join(elements[1:]) or "Event", "".join(content))
        content.clear()

    def start(tag: str, attributes: dict[str, str]) -> None:
        nonlocal unnamed
        if content:
            flush()
        name = tag.rpartition("}")[2]
        if not elements and name != "Event":
            raise ValueError("The root must be an Event element.")
        if name == "Data" and len(elements) == 2 and elements[1] == "EventData":
            if "Name" in attributes:
                name = attributes.pop("Name")
            else:
                name = str(unnamed)
                unnamed += 1
        elements.append(name)
        if attributes:
            for attr, value in attributes.items():
                keep(".".join([*elements[1:], attr.rpartition("}")[2]]), value)

    def end(tag: str) -> None:
        if content:
            flush()
        elements.pop()

    parser = expat.ParserCreate(namespace_separator="}")
    parser.StartDoctypeDeclHandler = _refuse_doctype
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = content.append
    try:
        parser.Parse(line, True)
    except (expat.ExpatError, ValueError, LookupError, OverflowError):
        return None
    return fields


def w3c(line: str, header: str | None) -> Data | None:
    """Return the columns that a #Fields line names, or None when they do not match the line.

    Leave out the columns that hold only a hyphen.
    """
    if not header or not header.startswith("#Fields:"):
        return None
    names = [s for s in header.removeprefix("#Fields:").split(" ") if s]
    values = [s for s in line.split(" ") if s]
    if not names or len(names) != len(values) or len(set(names)) != len(names):
        return None
    return {k: v for k, v in zip(names, values, strict=True) if v != "-"}


def regex(line: str, pattern: re.Pattern[str]) -> Data | None:
    """Return the named groups of a pattern, or None when it does not match the whole line."""
    match = pattern.fullmatch(line)
    return match.groupdict() if match else None


def parse(line: str, parser: str | re.Pattern[str], header: str | None) -> Data | None:
    """Split a line into fields with the parser of a route. Return None when it does not fit."""
    if isinstance(parser, re.Pattern):
        return regex(line, parser)
    if parser == "kv":
        return kv(line)
    if parser == "w3c":
        return w3c(line, header)
    return xml_event(line)
