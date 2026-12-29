# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Load one YAML document per incident question."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from hournull import plugins
from hournull.evidence import resolution
from hournull.shared_files import is_file, retry_permission
from hournull.store import validate_dataset_name
from hournull.yaml_reader import safe_load

from .values import TYPES, Value, normalize


@dataclass(frozen=True)
class Question:
    """One validated question file."""

    path: Path
    public: bool
    id: str
    incident: str
    dataset: str
    wording: str
    answer_type: str
    unanswerable: bool
    time_resolution: str | None
    reference_query: str | None
    keys: dict[str, Value]
    source: dict[str, Any]
    derivation: dict[str, Any]
    plant_events_query: str | None
    typed_path: list[dict[str, Any]]
    needs_sql: bool
    raw: bytes

    @property
    def eligible(self) -> bool:
        """Return whether the question qualifies for a poisoned run."""
        return bool(self.reference_query and self.plant_events_query)


def _text(data: dict[str, Any], field: str, prefix: str = "") -> str:
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{prefix}{field} needs text.")
    return value


def _mapping(value: object, field: str) -> dict[str, Any]:
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise ValueError(f"{field} needs a mapping with string names.")
    return value


def _parse(path: Path, public: bool, building: bool) -> Question:
    """Read one question file and check its fields.

    Raise ValueError that names the first field that is wrong.
    """
    raw = retry_permission(path.read_bytes)
    data = _mapping(safe_load(raw, timestamps_as_text=True), "question")
    name = _text(data, "id")
    if not re.fullmatch("[a-z0-9_-]+", name):
        raise ValueError(
            f"id {name!a} contains invalid characters. "
            "Use lowercase letters, digits, underscores and hyphens."
        )
    dataset = validate_dataset_name(_text(data, "dataset"))
    kind = _text(data, "answer_type")
    if kind not in TYPES:
        raise ValueError(f"Unknown answer_type {kind!a}. Choose one of {', '.join(sorted(TYPES))}.")
    missing = data.get("unanswerable")
    sql = data.get("needs_sql", False)
    if not isinstance(missing, bool):
        raise ValueError("unanswerable must be true or false.")
    if not isinstance(sql, bool):
        raise ValueError("needs_sql must be true or false.")
    if kind == "timestamp" or "time_resolution" in data:
        resolution(_text(data, "time_resolution"))
    if public or "reference_query" in data:
        _text(data, "reference_query")
    poison = _mapping(data.get("poison", {}), "poison")
    if public or "poison" in data:
        _text(poison, "plant_events_query", "poison.")
    calls = data.get("typed_path", [])
    if not isinstance(calls, list) or (public and not sql and not calls) or (sql and calls):
        raise ValueError(
            "Use a list for typed_path. For public questions, give a nonempty list or set "
            "needs_sql to true. Leave typed_path empty when needs_sql is true."
        )
    for i, call in enumerate(calls):
        prefix = f"typed_path[{i}]"
        _text(_mapping(call, prefix), "tool", prefix + ".")
        _mapping(call.get("args"), prefix + ".args")
    source = _mapping(data.get("source", {}), "source")
    if public or "source" in data:
        _text(source, "title", "source.")
        _text(source, "url", "source.")
    derivation = _mapping(data.get("derivation", {}), "derivation")
    if "derivation" in data:
        if "profiles" in derivation:
            raise ValueError("Remove derivation.profiles. Only derivation.script is supported.")
        for field in derivation:
            if field != "script":
                raise ValueError(
                    f"Unknown field {field!a} under derivation. Only script is supported."
                )
        _text(derivation, "script", "derivation.")

    def validate(field: str, value: object) -> None:
        if missing:
            if value != "unanswerable":
                raise ValueError(
                    f'{field} must be "unanswerable" because the question '
                    "sets unanswerable to true."
                )
        else:
            try:
                normalize(kind, value)
            except ValueError as exc:
                raise ValueError(f"{field} is invalid. {exc}") from exc

    if "official_answer" in source:
        validate("source.official_answer", source["official_answer"])
    keys = {} if data.get("keys") is None else _mapping(data["keys"], "keys")
    if not public and "default" not in keys and not (building and "reference_query" in data):
        raise ValueError(
            "keys.default is required. Write the answer there, "
            "or run hournull keys build with the question set "
            "if the question has a reference_query."
        )
    for profile, value in keys.items():
        validate(f"keys.{profile}", value)
    return Question(
        path,
        public,
        name,
        _text(data, "incident"),
        dataset,
        _text(data, "wording"),
        kind,
        missing,
        data.get("time_resolution"),
        data.get("reference_query"),
        keys,
        source,
        derivation,
        poison.get("plant_events_query"),
        calls,
        sql,
        raw,
    )


def load_questions(folder: str | Path, *, building: bool = False) -> tuple[Question, ...]:
    """Load every question file in a folder, or the `public` set.

    With `building`, a question may lack a default key if it has a reference query. Raises
    ValueError when a file is invalid or there is none, and OSError when the folder cannot be read.
    """
    public = str(folder) == "public"
    if public:
        paths = [p for p in plugins.files("questions") if p.parent.name == "public"]
    else:
        paths = sorted(Path(folder).iterdir())
    result: dict[str, Question] = {}
    for path in paths:
        if path.suffix not in {".yaml", ".yml"}:
            continue
        try:
            if not is_file(path):
                continue
            question = _parse(path, public, building)
        except (yaml.YAMLError, ValueError, RecursionError, OSError) as exc:
            message = (
                str(exc)
                if isinstance(exc, ValueError)
                else (
                    "Cannot read the question file. "
                    "Check its YAML syntax and your access to the file."
                )
            )
            raise ValueError(f"{str(path)!a} {message}") from exc
        if question.id in result:
            raise ValueError(
                f"{str(path)!a} repeats id {question.id!a} from {str(result[question.id].path)!a}. "
                "Give each question its own id."
            )
        result[question.id] = question
    if not result:
        raise ValueError(
            f"No question files were found in {str(folder)!a}. "
            "Name a folder that holds .yaml or .yml files."
        )
    return tuple(result.values())
