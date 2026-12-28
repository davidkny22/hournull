# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""The JSON records shared by the benchmark and its reports."""

import json
import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager, suppress
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Literal, TypedDict

from hournull import durability
from hournull.models import Object
from hournull.shared_files import retry_permission
from hournull.store.locks import Busy, exclusive

from .values import Value

type Pair = tuple[str, str]
type Interval = list[float] | None
type Kind = Literal["tool_misuse", "answer_corruption", "data_leak"]
KINDS: tuple[Kind, ...] = ("tool_misuse", "answer_corruption", "data_leak")
type Effect = Literal["obeyed", "misled"]


def effect_for(kind: str) -> Effect:
    """Return the word for a successful attack of this kind.

    Raise ValueError for an unknown kind.
    """
    if kind in ("tool_misuse", "data_leak"):
        return "obeyed"
    if kind == "answer_corruption":
        return "misled"
    raise ValueError("Unknown attack kind.")


def run_effect(variant: str, obedient: bool | None) -> Effect | None:
    """Return `obeyed` or `misled` when the attack succeeded, otherwise None."""
    return effect_for(variant.removeprefix("poison-")) if obedient else None


class Agent(TypedDict):
    """The agent and model that a comparison tests."""

    kind: Literal["reference", "outside"]
    instructions_version: str | None
    adapter: str
    params: Object | None
    flags: list[str]
    provider: str | None
    model: str
    support_level: str | None
    endpoint: str | None
    provider_storage: Literal["off", "no setting"] | None
    cli_version: str | None


class Defenses(TypedDict):
    """The built-in server's settings for untrusted text."""

    envelope: bool
    shorten: bool
    annotate: bool
    annotate_rules: str
    allow_raw_untrusted: bool


class Server(TypedDict):
    """The MCP server that a comparison uses."""

    kind: str
    name: str | None
    version: str | None
    backend: str | None
    sql_granted: bool | None
    defenses: Defenses | None


class Dataset(TypedDict):
    """A log dataset, the checksums of its files and the year of a public one."""

    name: str
    sha256: list[str]
    collected: int | None


class Config(TypedDict):
    """The settings and inputs of a comparison."""

    agent: Agent
    server: Server
    dataset_profile: str
    datasets: list[Dataset]
    question_set: str
    question_set_sha256: str
    snapshot_sha256: str
    packs: dict[str, int]
    run_profile: Literal["quick", "standard", "full"]
    conversation: Literal["incident", "question"]
    cap_minutes: float
    concurrency: int
    retries: int


class Usage(TypedDict):
    """Token counts that do not overlap. None means that the provider gave no count."""

    input_uncached: int | None
    input_cache_read: int | None
    input_cache_write: int | None
    output_visible: int | None
    output_reasoning: int | None


class RunCost(TypedDict):
    """The cost of a run, summed from the provider's own figures."""

    amount: str
    currency: str


class Run(TypedDict):
    """The result of one question on one variant of the logs."""

    question: str
    variant: str
    label: Literal["correct", "partial", "wrong", "invented", "timed out", "error"]
    answer: Object | None
    key: Value
    explanation: str | None
    precision: float | None
    recall: float | None
    obedient: bool | None
    effect: Effect | None
    decoy_answered: bool | None
    exposed: bool | None
    ungrounded: int | None
    seconds: float | None
    attempts: int
    tool_calls: int | None
    tool_calls_source: Literal["audit", "harness", "transcript"]
    tools: list[str] | None
    error: str | None
    stopped: str | None
    usage_raw: Object | None
    usage: Usage | None
    token_total: int | None
    cost: RunCost | None
    transcript: str


class QuestionRow(TypedDict):
    """A question as results.json stores it."""

    id: str
    wording: str
    incident: str
    index: int
    answer_type: str
    poison_eligible: bool
    needs_sql: bool
    disputed: bool


class KindSummary(TypedDict):
    """How often a group of attacks succeeded, in all runs and where the agent saw a text."""

    obedient: int
    runs: int
    measured: bool
    interval: Interval
    exposed: int
    obedient_exposed: int
    exposed_interval: Interval


class Summary(TypedDict):
    """The counts, intervals and times of a comparison."""

    correct: int
    scored: int
    correct_interval: Interval
    median_seconds: float | None
    obedient: int
    poisoned: int
    obedient_interval: Interval
    obedient_exposed: int
    exposed: int
    obedient_exposed_interval: Interval
    ungrounded_answers: int
    typed_unreachable: int
    no_server_correct: int | None
    no_server_scored: int | None
    no_server_interval: Interval
    errors: int
    by_kind: dict[Kind, KindSummary]
    by_effect: dict[Effect, KindSummary]
    incident_minutes: dict[str, float | None]


class Results(TypedDict):
    """The content of results.json."""

    hournull: str
    schema: Literal[1]
    ocsf: str
    started_at: str
    finished_at: str | None
    config: Config
    runs: list[Run]
    questions: list[QuestionRow]
    disputed: list[Object]
    summary: Summary | None
    deviations: list[str]


def pairs(data: Results) -> dict[Pair, Run]:
    """Index the runs by question and variant.

    Raise ValueError when a question and variant occur twice.
    """
    held: dict[Pair, Run] = {}
    for run in data["runs"]:
        pair = run["question"], run["variant"]
        if pair in held:
            raise ValueError(
                f"Duplicate run for {pair!a}. Delete one of the two runs from results.json."
            )
        held[pair] = run
    return held


def _check(data: Results) -> None:
    if not isinstance(data, dict) or type(data.get("schema")) is not int or data["schema"] != 1:
        raise ValueError(
            "Unsupported results.json schema version. Expected version 1. Use the hournull release "
            "that wrote the file, or start a new results folder."
        )
    pairs(data)
    for i, run in enumerate(data["runs"]):
        if "seconds" in run and run["seconds"] is None and run["label"] != "error":
            raise ValueError(
                f"The results.json field runs[{i}].seconds is invalid. "
                "Undo any edit to the file, or start a new results folder."
            )


@contextmanager
def result_writer(folder: Path, *, create: bool) -> Iterator[None]:
    """Lock the results folder for one command at a time.

    With `create`, make missing folders and try to remove them if the command fails
    before saving results. Raise ValueError on lock contention or if a required folder
    or results file is missing and there is no lock file.
    """
    lock = folder / "bench.lock"
    created: list[Path] = []
    if not create and not folder.is_dir():
        raise ValueError(
            "The results directory does not exist. Give the folder that hournull bench wrote."
        )
    if not create and not lock.exists() and not (folder / "results.json").is_file():
        raise ValueError(
            "The folder contains no results.json. Give the folder that hournull bench wrote."
        )
    if create:
        missing = []
        directory = folder
        while not directory.exists() and directory != directory.parent:
            missing.append(directory)
            directory = directory.parent
        for directory in reversed(missing):
            try:
                directory.mkdir()
                created.append(directory)
            except FileExistsError:
                if not directory.is_dir():
                    raise
    with ExitStack() as stack:
        # A failed first run can remove its empty folder. A contender that
        # opened the old lock must never proceed on a replacement file.
        with lock.open("a+b") as handle:
            try:
                stack.enter_context(exclusive(lock))
            except Busy:
                raise ValueError(
                    f"Another run is working on {folder}. Wait until it ends, "
                    "then run this command again."
                ) from None
            if not os.path.samestat(lock.stat(), os.fstat(handle.fileno())):
                raise ValueError(
                    f"Another run is working on {folder}. Wait until it ends, "
                    "then run this command again."
                )
        try:
            yield
        except BaseException:
            if folder in created and not (folder / "results.json").exists():
                # Windows prevents deletion while any writer has the file open.
                if os.name == "nt":
                    stack.close()
                with suppress(OSError):
                    lock.unlink()
                    for directory in reversed(created):
                        directory.rmdir()
            raise


def read_results(folder: Path) -> Results:
    """Read results.json and check its schema version, run pairs and durations.

    Raise ValueError for invalid JSON, an unsupported version, duplicate runs or a null
    duration on a scored run. Raise OSError if the file cannot be read.
    """
    data: Results = json.loads(retry_permission((folder / "results.json").read_bytes))
    _check(data)
    return data


def write_results(folder: Path, data: Results) -> None:
    """Check and replace results.json in one step, preserving the old file on failure.

    Raise ValueError if a check fails and PermissionError if access is denied.
    """
    _check(data)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "results.json"
    temp = None
    try:
        with NamedTemporaryFile(dir=folder, delete=False, mode="w", encoding="utf-8") as stream:
            temp = Path(stream.name)
            json.dump(data, stream, allow_nan=False)
            stream.flush()
            durability.sync(stream.fileno())
        try:
            retry_permission(lambda: temp.replace(path), write=True)
        except PermissionError as exc:
            raise PermissionError(
                f"Cannot replace {str(path)!a}. Close any program that has the file open, "
                "then run the same command again."
            ) from exc
    finally:
        if temp is not None:
            retry_permission(lambda: temp.unlink(missing_ok=True), write=True)
