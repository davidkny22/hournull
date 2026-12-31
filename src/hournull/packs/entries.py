# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the syntax of field expressions and their arguments."""

import re
from collections.abc import Callable
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .model import Data, Entry, Operation

PLACEHOLDER = re.compile(r"\{([^{}]+)\}")
# The strptime directives that read a year. The others leave it at 1900.
_YEARS = {"Y", "y", "G", "c", "x"}
type Report = Callable[[str, str], None]


def keys(data: Data, allowed: set[str], report: Report, prefix: str = "") -> None:
    """Report every key that is not allowed."""
    for key in data:
        if key not in allowed:
            report(prefix + str(key), f"The key is unknown. Use {', '.join(sorted(allowed))}.")


def operation(value: Any, *, parser: bool = False) -> Operation | None:
    """Return the name and argument of a transform, or of a time parser when parser is true.

    Return None when the value is not a valid one.
    """
    simple = (
        {"iso8601", "epoch_s", "epoch_ms", "epoch"}
        if parser
        else {
            "lower",
            "upper",
            "strip",
            "short_host",
            "url_host",
            "url_port",
            "account_name",
            "account_domain",
            "int",
            "float",
        }
    )
    if isinstance(value, str) and value in simple:
        return value, None
    if not isinstance(value, dict) or len(value) != 1:
        return None
    name, arg = next(iter(value.items()))
    if parser:
        if name == "strptime" and isinstance(arg, str) and arg:
            return name, arg
    elif (
        name == "default"
        or (name == "index" and type(arg) is int)
        or (name == "split" and isinstance(arg, str) and arg)
        or (name == "map_values" and isinstance(arg, dict))
    ):
        return name, arg
    return None


def check_indices(path: str, target: str, report: Report) -> None:
    """Report a path that has an index with a leading zero."""
    if re.search(r"(?:^|\.)0[0-9]+(?:\.|$)", path):
        report(target, "An index cannot have a leading zero.")


def entry(data: Any, target: str, report: Report) -> Entry | None:
    """Return one entry of a map, and report its problems. Return None when it is not a mapping."""
    if not isinstance(data, dict):
        report(target, "Supply a mapping.")
        return None
    allowed = {"from", "template", "value", "transform", "parse"}
    if target == "map.time":
        allowed.add("tz")
    keys(data, allowed, report, target + ".")
    choices = data.keys() & {"from", "template", "value"}
    kind = next(iter(choices), "")
    arg = data.get(kind)
    if len(choices) != 1:
        report(target, "Supply exactly one of from, template or value.")
    elif kind != "value" and (not isinstance(arg, str) or not arg):
        report(target + "." + kind, "Supply nonempty text.")
    elif kind == "from" and isinstance(arg, str):
        check_indices(arg, target, report)
    elif kind == "template" and isinstance(arg, str):
        for name in PLACEHOLDER.findall(arg):
            check_indices(name, target, report)
    transforms = []
    steps = data.get("transform", [])
    if not isinstance(steps, list):
        report(target + ".transform", "Supply a list of transforms.")
    else:
        for i, step in enumerate(steps):
            op = operation(step)
            if op is None:
                report(
                    f"{target}.transform.{i}",
                    "Use lower, upper, strip, int, float, short_host, url_host, url_port, "
                    "account_name or account_domain, or a mapping of split, index, map_values or "
                    "default to its argument.",
                )
            else:
                transforms.append(op)
    parser = operation(data.get("parse"), parser=True)
    if target == "map.time" and "parse" not in data:
        report(
            target + ".parse",
            "The event time needs a parser. "
            "Supply iso8601, epoch, epoch_s, epoch_ms or a strptime mapping.",
        )
    elif "parse" in data and parser is None:
        report(
            target + ".parse",
            "The time parser is invalid. "
            "Supply iso8601, epoch, epoch_s, epoch_ms or a strptime mapping.",
        )
    elif parser and parser[0] == "strptime" and not _YEARS & set(re.findall("%(.)", parser[1])):
        report(
            target + ".parse",
            "The time format has no year, so every time would fall in the year 1900. Add the year "
            "with a template, such as template: '2026 {when}' and strptime: '%Y %b %d %H:%M:%S', "
            "or use a Python converter.",
        )
    zone = None
    if "tz" in data and "tz" in allowed:
        try:
            if not isinstance(data["tz"], str):
                raise ValueError
            zone = ZoneInfo(data["tz"])
        except (ZoneInfoNotFoundError, ValueError, OSError):
            report(target + ".tz", "Supply an IANA time zone name.")
    return Entry(kind, arg, tuple(transforms), parser, zone)
