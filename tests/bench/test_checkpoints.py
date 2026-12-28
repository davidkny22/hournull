# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Protect completed answers across writes and restarts."""

import multiprocessing
import os
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest

from hournull import durability, shared_files
from hournull.bench.comparison import recompute, record_run, resume
from hournull.bench.results import read_results, write_results

from .result_cases import TOOL, run
from .result_cases import folder as folder


def detect(question, result):
    return result["answer"] == {"type": question["answer_type"], "value": 9}


def test_resume(folder):
    data = read_results(folder)
    config = data["config"]
    version = data["hournull"]
    clean = [(q, "clean") for q in "abcdeg"]
    schedule = [*clean, ("a", TOOL), ("f", "clean"), ("b", "clean")]
    data["runs"] = [run("a"), run("a", TOOL), run("f", label="error")]
    write_results(folder, data)
    other = deepcopy(config)
    other["retries"] += 1
    for settings, v in [(other, version), (config, "other")]:
        with pytest.raises(ValueError, match="differs"):
            resume(folder, data, settings, v, schedule, detect=detect, builtin=True, baseline=False)
    assert (
        resume(folder, data, config, version, schedule, detect=detect, builtin=True, baseline=False)
        == clean
    )
    assert read_results(folder) == data
    assert len(data["runs"]) == 2
    config["conversation"] = "question"
    record_run(folder, data, run("a"), detect=detect, builtin=True, baseline=False)
    assert (
        resume(folder, data, config, version, schedule, detect=detect, builtin=True, baseline=False)
        == clean[1:]
    )
    with pytest.raises(ValueError, match="Duplicate"):
        record_run(folder, data, run("a"), detect=detect, builtin=True, baseline=False)
    assert read_results(folder) == data
    (folder / "results.json").write_text('{"schema":2}', encoding="utf-8")
    with pytest.raises(ValueError, match="schema version"):
        read_results(folder)


def test_loaded_variant(folder):
    data = read_results(folder)
    data["runs"] = [run("a"), run("b"), run("a", TOOL)]
    write_results(folder, data)
    before = (folder / "results.json").read_bytes()

    def pending(schedule):
        return resume(
            folder,
            data,
            data["config"],
            data["hournull"],
            iter(schedule),
            detect=detect,
            builtin=False,
            baseline=False,
        )

    assert pending([("a", TOOL), ("b", TOOL)]) == [("b", TOOL)]
    assert pending([("c", "clean")]) == [("c", "clean")]
    assert (folder / "results.json").read_bytes() == before
    assert read_results(folder) == data
    clean = [(q["id"], "clean") for q in data["questions"]]
    assert pending(clean) == clean
    assert read_results(folder)["runs"] == [run("a", TOOL)]


def hold_file(path, ready, release):
    with path.open("rb"):
        ready.set()
        assert release.wait(30)


@pytest.mark.skipif(os.name != "nt", reason="Windows readers block file replacement.")
@pytest.mark.parametrize("transient", [True, False])
def test_busy_file(folder, transient, monkeypatch):
    if not transient:
        monkeypatch.setattr(shared_files, "_WRITE_LIMIT", 0.1)
    path = folder / "results.json"
    before = path.read_bytes()
    data = read_results(folder)
    data["runs"].append(run("h"))
    ctx = multiprocessing.get_context("spawn")
    ready, release = ctx.Event(), ctx.Event()
    child = ctx.Process(target=hold_file, args=(path, ready, release))
    replace = Path.replace
    attempts = 0

    def observed(source, target):
        nonlocal attempts
        attempts += 1
        try:
            return replace(source, target)
        except PermissionError:
            if transient:
                release.set()
            raise

    child.start()
    try:
        assert ready.wait(15)
        with patch.object(Path, "replace", observed):
            if transient:
                write_results(folder, data)
                assert read_results(folder) == data
            else:
                with pytest.raises(PermissionError, match=r"results\.json"):
                    write_results(folder, data)
                assert path.read_bytes() == before
        assert attempts > 1
        assert list(folder.iterdir()) == [path]
    finally:
        release.set()
        child.join(10)
        if child.is_alive():
            child.kill()
            child.join(10)
    assert child.exitcode == 0


def test_sync_before_replace(folder):
    path = folder / "results.json"
    before = path.read_bytes()
    data = read_results(folder)
    data["runs"].append(run("h"))

    def fail_sync(fd):
        assert os.fstat(fd).st_size > 0
        raise OSError("Disk sync failed.")

    with (
        patch.object(durability, "sync", fail_sync),
        pytest.raises(OSError, match="Disk sync failed"),
    ):
        write_results(folder, data)
    assert path.read_bytes() == before
    assert list(folder.iterdir()) == [path]


def interrupted_write(folder, ready):
    def pause(path, target):
        ready.set()
        import time

        time.sleep(30)

    with patch.object(Path, "replace", pause):
        record_run(
            folder, read_results(folder), run("h"), detect=detect, builtin=True, baseline=True
        )


def test_killed_writer(folder):
    path = folder / "results.json"
    before = path.read_bytes()
    ctx = multiprocessing.get_context("spawn")
    ready = ctx.Event()
    child = ctx.Process(target=interrupted_write, args=(folder, ready))
    child.start()
    try:
        assert ready.wait(15)
    finally:
        child.kill()
        child.join(10)
    assert not child.is_alive()
    assert path.read_bytes() == before


def test_nested_extensions(folder):
    data = read_results(folder)
    recompute(data, detect, builtin=True, baseline=True)
    data["summary"]["by_kind"]["tool_misuse"]["extension"] = {"flag": True}
    record_run(folder, data, run("h"), detect=detect, builtin=True, baseline=True)
    summary = read_results(folder)["summary"]
    assert summary["by_kind"]["tool_misuse"]["extension"] == {"flag": True}
    assert summary["scored"] == 6
