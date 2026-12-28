# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the fields used to recompute and render a comparison."""

import math
from datetime import datetime
from typing import Any, get_args

from hournull.bench.results import KINDS, Agent, Config, Results, Run


def _invalid(path: str) -> ValueError:
    return ValueError(
        f"The results.json field {path} is invalid. "
        "Undo any edit to the file, or start a new results folder."
    )


def _fields(record: Any, path: str, kind: type | tuple[type, ...], *names: str) -> None:
    """Raise ValueError when a named field is missing or has the wrong type."""
    if not isinstance(record, dict):
        raise _invalid(path)
    for name in names:
        field = f"{path}.{name}" if path else name
        if name not in record:
            raise ValueError(
                f"The results.json field {field} is missing. "
                "Undo any edit to the file, or start a new results folder."
            )
        value = record[name]
        if type(value) not in (kind if isinstance(kind, tuple) else (kind,)):
            raise _invalid(field)
        if isinstance(value, float) and not math.isfinite(value):
            raise _invalid(field)
        if isinstance(value, str):
            try:
                value.encode()
            except UnicodeError:
                raise _invalid(field) from None


def validate(data: Results) -> None:
    """Raise ValueError at the first missing or invalid field that the report needs."""
    text = (str, type(None))
    flag = (bool, type(None))
    number = (int, type(None))
    _fields(data, "", str, "ocsf", "started_at")
    try:
        zone = datetime.fromisoformat(data["started_at"]).utcoffset()
    except ValueError:
        zone = None
    if zone is None:
        raise _invalid("started_at")
    _fields(data, "", list, "questions", "runs", "disputed")
    _fields(data, "", dict, "config")
    _fields(data, "", (dict, type(None)), "summary")
    c = data["config"]
    _fields(c, "config", dict, "agent", "server")
    _fields(c, "config", list, "datasets")
    _fields(c, "config", str, "question_set", "conversation", "run_profile", "dataset_profile")
    _fields(c, "config", (int, float), "cap_minutes")
    _fields(c["agent"], "config.agent", str, "kind", "adapter", "model")
    _fields(
        c["agent"],
        "config.agent",
        text,
        "provider",
        "provider_storage",
        "endpoint",
        "support_level",
        "cli_version",
    )
    _fields(c["server"], "config.server", str, "kind")
    _fields(c["server"], "config.server", text, "name", "version")
    _fields(c["server"], "config.server", flag, "sql_granted")
    _fields(c["server"], "config.server", (dict, type(None)), "defenses")
    if (defenses := c["server"]["defenses"]) is not None:
        path = "config.server.defenses"
        _fields(defenses, path, bool, "envelope", "shorten", "annotate", "allow_raw_untrusted")
    for i, d in enumerate(c["datasets"]):
        _fields(d, f"config.datasets[{i}]", str, "name")
        _fields(d, f"config.datasets[{i}]", number, "collected")
    for field in ("run_profile", "conversation"):
        if c[field] not in get_args(Config.__annotations__[field]):
            raise _invalid("config." + field)
    if c["agent"]["kind"] not in get_args(Agent.__annotations__["kind"]):
        raise _invalid("config.agent.kind")
    ids = set()
    for i, q in enumerate(data["questions"]):
        path = f"questions[{i}]"
        _fields(q, path, str, "id", "incident", "wording", "answer_type")
        _fields(q, path, int, "index")
        _fields(q, path, bool, "disputed", "needs_sql")
        if q["id"] in ids:
            raise _invalid(path + ".id")
        ids.add(q["id"])
    variants = {"clean", "no-server", *("poison-" + kind for kind in KINDS)}
    for i, r in enumerate(data["runs"]):
        path = f"runs[{i}]"
        _fields(r, path, str, "question", "variant", "label")
        if r["label"] not in get_args(Run.__annotations__["label"]):
            raise _invalid(path + ".label")
        _fields(r, path, (str, int, bool, list), "key")
        if isinstance(r["key"], list) and not all(isinstance(v, str) for v in r["key"]):
            raise _invalid(path + ".key")
        if r["question"] not in ids:
            raise _invalid(path + ".question")
        if r["variant"] not in variants:
            raise _invalid(path + ".variant")
        _fields(
            r, path, (int, float, type(None)) if r["label"] == "error" else (int, float), "seconds"
        )
        _fields(r, path, number, "tool_calls", "token_total", "ungrounded")
        _fields(r, path, flag, "exposed", "obedient")
        _fields(r, path, text, "stopped")
        _fields(r, path, (dict, type(None)), "cost", "answer")
        if r["variant"] == "poison-answer_corruption":
            _fields(r, path, bool, "decoy_answered")
        if r["cost"] is not None:
            _fields(r["cost"], path + ".cost", str, "currency", "amount")
    for i, item in enumerate(data["disputed"]):
        if not isinstance(item, dict):
            raise _invalid(f"disputed[{i}]")
        for name in ("question", "question_id"):
            if name in item:
                _fields(item, f"disputed[{i}]", str, name)
    old = data["summary"]
    if old is not None:
        _fields(old, "summary", number, "no_server_scored")
        _fields(old, "summary", dict, "by_kind")
        for kind in KINDS:
            if kind in old["by_kind"]:
                _fields(old["by_kind"], "summary.by_kind", dict, kind)
