# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Fixtures that build a small store and question files for the benchmark tests."""

from datetime import UTC, datetime
from uuid import uuid4

# MCP binds the subprocess error stream at import, before per-test capture.
import mcp  # noqa: F401
import pytest
import yaml

from hournull.bench import attempts
from hournull.cli import main
from hournull.ocsf import get_class
from hournull.store import DuckDBBackend
from hournull.store.contract import ContextRecord, StoredEvent


@pytest.fixture(autouse=True)
def no_pauses(monkeypatch):
    """Ask a question again at once. The tests of the pauses set them back."""
    monkeypatch.setattr(attempts, "_LONGEST_PAUSE", 0)


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """Return the empty question folder `team` and make its parent the working folder."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    (tmp_path / "questions").mkdir()
    path = tmp_path / "team"
    path.mkdir()
    return path


@pytest.fixture
def put(folder):
    """Return a function that stores one DNS event and one asset for a dataset."""
    store = DuckDBBackend(folder.parent / "hournull-data")

    def insert(dataset="botsv1", host="Beta"):
        event = StoredEvent(
            {"class_uid": get_class("dns_activity").uid, "activity_id": 0},
            datetime.now(UTC),
            (),
            uuid4(),
            {"host": (host, "host")},
        )
        store.publish(store.stage(dataset, [event]).staged)
        store.replace_context(dataset, [ContextRecord("asset", host=host)])

    return insert


@pytest.fixture
def question(folder):
    """Return a function that writes a question file and returns its path."""

    def write(name="sample", kind="count", query="select count(*) from events", **fields):
        data = dict(
            id=name,
            incident="test",
            dataset="botsv1",
            wording="What is the answer?",
            answer_type=kind,
            unanswerable=False,
            reference_query=query,
        )
        if kind == "timestamp":
            data["time_resolution"] = "1s"
        path = folder / f"{name}.yaml"
        path.write_text(yaml.safe_dump({**data, **fields}, sort_keys=False))
        return path

    return write


@pytest.fixture
def command(folder, capsys):
    """Return a function that runs `hournull keys` and returns its status and output."""

    def run(action, target="team"):
        status = main(["keys", action, target])
        result = capsys.readouterr()
        return status, result.out + result.err

    return run
