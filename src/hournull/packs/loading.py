# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Load mapping packs and collect diagnostics by route and key."""

import re
import tomllib
from importlib import import_module
from pathlib import Path
from typing import Any

import yaml

from hournull import ocsf, plugins
from hournull.yaml_reader import safe_load

from .entries import Report, check_indices, entry, keys
from .model import Data, Pack, Route

with Path(__file__).with_name("columns.toml").open("rb") as stream:
    COLUMNS = tomllib.load(stream)


def _pattern(value: Any, key: str, report: Report) -> re.Pattern[str] | None:
    try:
        if isinstance(value, str):
            return re.compile(value)
    except (re.error, OverflowError, RecursionError):
        pass
    report(key, "Supply a valid regular expression.")
    return None


def _table(value: Any, key: str, report: Report) -> Data:
    if isinstance(value, dict):
        return value
    report(key, "Supply a mapping.")
    return {}


def _strings(value: Any, key: str, report: Report) -> tuple[str, ...]:
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    report(key, "Supply a list of names.")
    return ()


def _expression(data: Any, target: str, report: Report) -> Any:
    if not isinstance(data, list):
        return entry(data, target, report)
    if not data:
        report(target, "Supply at least one entry.")
    return tuple(entry(item, target, report) for item in data)


def _route(raw: Any, report: Report) -> Route | None:
    data = _table(raw, "route", report)
    keys(
        data,
        {"class", "activity", "parse", "map", "when", "flagged", "trusted", "observables"},
        report,
    )
    name = data.get("class")
    schema = ocsf.get_class(name) if isinstance(name, str) else None
    if not schema:
        report("class", "Supply a known OCSF class name.")
    activity = data.get("activity")
    if isinstance(activity, str):
        if schema and activity.casefold() not in schema.activities:
            report(
                "activity",
                f"The class has no such activity. Use {', '.join(sorted(schema.activities))}.",
            )
    elif "activity" in data:
        activity = _expression(activity, "activity", report)
    parser: Any = data.get("parse")
    if isinstance(parser, dict) and "regex" in parser:
        keys(parser, {"regex"}, report, "parse.")
        parser = _pattern(parser["regex"], "parse.regex", report)
    elif "parse" in data and parser not in ("kv", "w3c", "xml_event"):
        report("parse", "Supply kv, w3c, xml_event or a regex mapping.")
    when = data.get("when", [])
    conditions = []
    for i, condition in enumerate(when if isinstance(when, list) else [when]):
        key = f"when.{i}"
        test = _table(condition, key, report)
        operators = {"equals", "in", "prefix", "exists"}
        keys(test, {"field", *operators}, report, key + ".")
        if not isinstance(test.get("field"), str) or not test["field"]:
            report(key + ".field", "Supply a field name.")
        else:
            check_indices(test["field"], key + ".field", report)
        if len(test.keys() & operators) != 1:
            report(key, "Supply exactly one of equals, in, prefix or exists.")
        if "in" in test and not isinstance(test["in"], list):
            report(key + ".in", "Supply a list.")
        if "exists" in test and type(test["exists"]) is not bool:
            report(key + ".exists", "Supply a boolean.")
        conditions.append(test)

    def check_path(path: Any, key: str) -> None:
        if not isinstance(path, str) or (schema and not schema.lookup(path)):
            report(
                key,
                "The OCSF path is unknown. Supply the path of an attribute that the class of this "
                "route has.",
            )
        elif schema:
            check_indices(path, key, report)
            parts = path.split(".")
            for i in range(1, len(parts)):
                parent = schema.lookup(".".join(parts[:i]))
                if parent and parent.is_array and not parts[i].isdecimal():
                    report(key, "Select an array element by number.")

    mapping = {}
    specifications = _table(data.get("map", {}), "map", report)
    for path, spec in specifications.items():
        if path == "unmapped":
            report(
                "map.unmapped",
                "hournull fills unmapped. Leave the source field out of map to keep it there.",
            )
        check_path(path, f"map.{path}")
        if isinstance(path, str):
            parent = path.rpartition(".")[0]
            while parent:
                if parent in specifications:
                    report(
                        f"map.{path}",
                        f"The map already sets {parent}. Remove one of the two entries.",
                    )
                    break
                parent = parent.rpartition(".")[0]
        expression = _expression(spec, f"map.{path}", report)
        if expression:
            mapping[path] = expression
    flags = _strings(data.get("flagged", []), "flagged", report)
    trusted = _strings(data.get("trusted", []), "trusted", report)
    for label, paths in (("flagged", flags), ("trusted", trusted)):
        for path in paths:
            check_path(
                ".".join("0" if s == "*" else s for s in path.split(".")), label + "." + path
            )
    for path in trusted:
        for flag in flags:
            if all(
                a == b or "*" in (a, b)
                for a, b in zip(path.split("."), flag.split("."), strict=False)
            ):
                report(
                    "trusted." + path,
                    f"The path is both trusted and flagged by {flag}. "
                    "Remove it from one of the lists.",
                )
    columns = _table(data.get("observables", {}), "observables", report)
    keys(columns, set(COLUMNS), report, "observables.")
    for column, path in columns.items():
        check_path(path, f"observables.{column}")
    if not schema:
        return None
    return Route(schema, activity, tuple(conditions), parser, mapping, flags, columns, trusted)


def load_pack(path: Path) -> Pack:
    """Read and check one mapping pack.

    Raise ValueError, which lists every problem by route and key, or OSError when the file cannot be
    read.
    """
    errors: list[str] = []
    try:
        data = safe_load(path.read_bytes(), errors=errors)
    except (yaml.YAMLError, RecursionError, ValueError) as exc:
        errors.append(f"{path}: The YAML is invalid. Correct its syntax.")
        raise ValueError("\n".join(errors)) from exc
    if not isinstance(data, dict):
        errors.append(f"{path.name}: Supply a mapping.")
        raise ValueError("\n".join(errors))
    name = data.get("pack")
    label = name if isinstance(name, str) and name else path.name

    errors = [f"{label}: {issue}" for issue in errors]

    def report(key: str, message: str) -> None:
        errors.append(f"{label}, {key}: {message}")

    keys(
        data,
        {"pack", "version", "ocsf_version", "match", "routes", "converter", "unmapped"},
        report,
    )
    if not isinstance(name, str) or not name:
        report("pack", "Supply a pack name.")
    if type(data.get("version")) is not int:
        report("version", "Supply an integer.")
    if data.get("ocsf_version") != ocsf.version:
        report("ocsf_version", f"Use {ocsf.version}.")
    if data.get("unmapped", "keep") != "keep":
        report("unmapped", "Use keep.")
    match = _table(data.get("match", {}), "match", report)
    keys(match, {"native", "splunk_sourcetype"}, report, "match.")
    types = _strings(match.get("splunk_sourcetype", []), "match.splunk_sourcetype", report)
    native = None
    if "native" in match:
        rule = _table(match["native"], "match.native", report)
        keys(rule, {"json_has_field", "line_matches"}, report, "match.native.")
        if len(rule.keys() & {"json_has_field", "line_matches"}) != 1:
            report("match.native", "Supply exactly one of json_has_field or line_matches.")
        if "line_matches" in rule:
            native = _pattern(rule["line_matches"], "match.native.line_matches", report)
        if "json_has_field" in rule:
            native = rule["json_has_field"]
            if not isinstance(native, str) or not native:
                report("match.native.json_has_field", "Supply a field name.")
            else:
                check_indices(native, "match.native.json_has_field", report)
    converter = None
    if "converter" in data:
        if "routes" in data:
            report("routes", "A pack cannot have both a converter and routes. Remove one of them.")
        try:
            module, attr = data["converter"].split(":")
            converter = getattr(import_module(module), attr)
            if not callable(converter):
                raise TypeError
        except Exception:
            report("converter", "Supply an importable module and function separated by a colon.")
    routes = []
    items = data.get("routes", [])
    if not isinstance(items, list) or (not items and "converter" not in data):
        report("routes", "Supply a nonempty list of routes.")
    else:
        for number, item in enumerate(items, 1):

            def problem(key: str, message: str, n: int = number) -> None:
                report(f"route {n}, {key}", message)

            route = _route(item, problem)
            if route:
                routes.append(route)
    if errors:
        raise ValueError("\n".join(errors))
    return Pack(
        data["pack"], data["version"], data["ocsf_version"], types, native, tuple(routes), converter
    )


def load_packs() -> tuple[Pack, ...]:
    """Return the packs in HOURNULL_PATH, then the packs of hournull itself.

    Raise ValueError when a pack is invalid or two packs have the same name.
    """
    packs = {}
    for path in plugins.files("packs"):
        if path.suffix.lower() in {".yaml", ".yml"}:
            pack = load_pack(path)
            if pack.name in packs:
                raise ValueError(
                    f"{path}: Another file already defines the pack {pack.name}. "
                    "Change pack in one of them."
                )
            packs[pack.name] = pack
    return tuple(packs.values())
