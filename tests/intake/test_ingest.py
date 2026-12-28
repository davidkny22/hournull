# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise file accounting through the command and the published store."""

import gzip
import json
from datetime import datetime
from hashlib import sha256
from itertools import pairwise
from pathlib import Path

import duckdb
import pytest

from hournull.cli import main
from hournull.config.schema import Scope
from hournull.store import DuckDBBackend
from hournull.store.contract import TypedQuery

ONE = b'{"at":"2020-01-01T00:00:00.000001Z","msg":"Server.."}\n'
TWO = b'{"at":"2020-01-01T00:00:00.000002Z","msg":"Next."}\n'
CMD = ["ingest", "--dataset", "web"]


def rows():
    """Return the rows from a search across all datasets and classes."""
    return (
        DuckDBBackend(Path("hournull-data"))
        .open_readonly()
        .run(TypedQuery("search_events"), Scope(datasets=("*",), classes=("*",)))
        .rows
    )


def test_timestamp_resolution_preserved_through_intake(logs):
    (logs / "input").write_bytes(TWO + ONE)
    assert main([*CMD, "logs"]) == 0
    first, second = rows()
    assert [r["time"] for r in (first, second)] == [
        "2020-01-01T00:00:00.000001+00:00",
        "2020-01-01T00:00:00.000002+00:00",
    ]
    assert first["event"]["time"] == second["event"]["time"] == 1577836800000
    assert first["event"]["metadata"]["original_time"] == "2020-01-01T00:00:00.000001Z"
    assert first["event"]["message"] == "Server.."
    assert duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet").project(
        "host"
    ).order("host").fetchall() == [("next",), ("server",)]


def test_malformed_locations(logs, capsys):
    data = b"{}\n" * 500 + b"{\n\n5\n{\n5\n" + b"{}\n" * 496
    (logs / "broken.gz").write_bytes(gzip.compress(data))
    assert main([*CMD, "logs"]) == 0
    output = capsys.readouterr().out
    assert "2 malformed. The JSON line is invalid. The first is at line 501." in output
    assert "2 malformed. The JSON line is not an object. The first is at line 503." in output


def test_counts(logs, capsys):
    (logs / "mixed").write_bytes(ONE + b'{\n{}\n{"at":"bad"}\n{"at":"x","skip":true}\n')
    assert main([*CMD, "logs"]) == 0
    output = capsys.readouterr().out
    assert "Records read 5, malformed 1, converted 2, unmatched 1, unrouted 1." in output
    assert output.count("Events produced 2, written 1, rejected 1.") == 2
    assert "event time" in output.lower()
    assert "bad" not in output
    assert len(rows()) == 1


def test_event_ids(logs, monkeypatch):
    from hournull.intake import events

    # Force a tie even when the machine takes a millisecond to convert a record.
    monkeypatch.setattr(events, "time_ns", lambda: 1_000_000)
    messages = [str(i) for i in range(3000)]
    (logs / "a").write_bytes(b"".join(ONE.replace(b"Server..", m.encode()) for m in messages))
    assert main([*CMD, "logs"]) == 0
    stored = duckdb.read_parquet("hournull-data/dataset=*/class=*/date=*/*.parquet")
    ordered = stored.order("hz_event_id").project(
        "hz_event_id, json_extract_string(event,'$.message')"
    )
    ids, actual = zip(*ordered.fetchall(), strict=True)
    assert list(actual) == messages
    assert all(uid.version == 7 for uid in ids)
    assert all(left < right for left, right in pairwise(ids))


def test_clock_rollback(monkeypatch):
    from hournull.intake import events

    stamps = iter([2_000_000, 1_000_000])
    monkeypatch.setattr(events, "time_ns", lambda: next(stamps))
    ids = events.identifiers()
    assert next(ids) < next(ids)


def test_path_order(logs, capsys):
    (logs / "a").write_bytes(ONE)
    (logs / "b").write_bytes(ONE + TWO)
    assert main([*CMD, "logs/b", "logs/a"]) == 0
    output = capsys.readouterr().out.splitlines()
    index = next(i for i, line in enumerate(output) if line.startswith(ascii(str(Path("logs/b")))))
    assert "has grown" in output[index + 1]
    assert [r["event"]["message"] for r in rows()] == ["Server.."]


def test_change_offset(logs):
    path = Path("context.yaml")
    path.write_text("services: []\nassets: []\nchanges:\n  - time: 2016-08-10T15:45:07-06:00\n")
    assert main([*CMD, "--context", str(path)]) == 0
    stored = duckdb.read_parquet("hournull-data/dataset=web-context/context-*.parquet")
    assert stored.project("time").fetchall() == [(datetime(2016, 8, 10, 21, 45, 7),)]


def test_identity(logs, capsys):
    (logs / "a").write_bytes(ONE)
    (logs / "b").write_bytes(ONE)
    (logs / "c").write_bytes(gzip.compress(ONE))
    (logs / "d").write_bytes(ONE + TWO)
    assert main([*CMD, "logs", "logs/a"]) == 0
    output = capsys.readouterr().out
    assert output.count("already read") == 3
    assert output.count("has grown") == 1
    assert len(rows()) == 1
    record = json.loads(Path("hournull-data/_ingested.jsonl").read_bytes())
    assert record["files"] == [{"sha256": sha256(ONE).hexdigest(), "length": len(ONE)}]
    (logs / "a").rename(logs / "renamed")
    assert main([*CMD, "logs"]) == 0
    assert len(rows()) == 1
    assert main(["ingest", "--dataset", "other", "logs"]) == 0
    assert {r["dataset"] for r in rows()} == {"web", "other"}


def test_older_shorter_copy_after_longer(logs):
    (logs / "a").write_bytes(ONE + TWO)
    (logs / "b").write_bytes(ONE)
    assert main([*CMD, "logs"]) == 0
    assert [r["event"]["message"] for r in rows()] == ["Server..", "Server..", "Next."]


@pytest.mark.parametrize("name", ["hz-canary", "unsafe-context", "../outside"])
def test_invalid_dataset(logs, name, monkeypatch, capsys):
    def forbidden(*args):
        pytest.fail("An invalid dataset reached the input.")

    monkeypatch.setattr("hournull.intake.importing.capture", forbidden)
    (logs / "a").write_bytes(ONE)
    assert main(["ingest", "--dataset", name, "logs"]) == 2
    assert "dataset name" in capsys.readouterr().err
    assert not Path("hournull-data").exists()


def test_hostile(logs, capsys):
    hostile = rb'{"at":"2020-01-01T00:00+00:00","msg":"\ud800\uDC00\ud800\u0000"}' + b"\n"
    deep = b'{"a":' + b"[" * 100000 + b"]" * 100000 + b"}\n"
    large = ONE.replace(b"Server..", b"x" * 10_000_000)
    broken = ONE.replace(b'"msg"', b'"level":"wrong","msg"')
    (logs / "hostile").write_bytes(hostile + deep + large + broken + TWO)
    assert main([*CMD, "logs"]) == 0
    # Python decides how deep it reads JSON, so the deep line is either malformed or unmatched.
    output = capsys.readouterr().out
    assert "Records read 5," in output and "converted 4," in output
    events = [r["event"] for r in rows()]
    assert events[0]["message"] == "\U00010000\\ud800\0"
    assert len(events[1]["message"]) == 10_000_000
    assert events[-1]["message"] == "Next."


def test_cut_gzip(logs, capsys):
    (logs / "cut").write_bytes(gzip.compress(ONE * 4000)[:-4])
    (logs / "next").write_bytes(TWO)
    assert main([*CMD, "logs"]) == 1
    assert [r["event"]["message"] for r in rows()] == ["Next."]
    output = capsys.readouterr().out
    assert "written 0" in output and "could not be read completely" in output


def test_context(logs):
    path = Path("context.yaml")
    for owner in ("first", "second"):
        path.write_text(f"services: []\nassets: [{{host: server, owner: {owner}}}]\nchanges: []")
        assert main([*CMD, "--context", str(path)]) == 0
    result = (
        DuckDBBackend(Path("hournull-data"))
        .open_readonly()
        .run(TypedQuery("lookup_context", kind="asset", key="server"), Scope(datasets=("web",)))
    )
    assert [row["owner"] for row in result.rows] == ["second"]


@pytest.mark.parametrize("step", ["conversion", "validation", "stage"])
def test_single_failure(logs, monkeypatch, capsys, step):
    from hournull.intake import batch

    convert = batch.convert
    check = batch.check
    stage = DuckDBBackend.stage

    def bad_conversion(record, *args, **kwargs):
        if record.payload["msg"] == "Server..":
            raise RuntimeError("secret")
        return convert(record, *args, **kwargs)

    def bad_check(item, *args):
        if item.event["message"] == "Server..":
            raise RuntimeError("secret")
        return check(item, *args)

    def bad_stage(self, dataset, events):
        if any(item.event["message"] == "Server.." for item in events):
            raise ValueError("secret")
        return stage(self, dataset, events)

    if step == "conversion":
        monkeypatch.setattr(batch, "convert", bad_conversion)
    elif step == "validation":
        monkeypatch.setattr(batch, "check", bad_check)
    else:
        monkeypatch.setattr(DuckDBBackend, "stage", bad_stage)
    (logs / "mixed").write_bytes(ONE + TWO)
    assert main([*CMD, "logs"]) == 0
    output = capsys.readouterr().out
    assert "secret" not in output
    assert output.count("Events produced 2, written 1, rejected 1.") == 2
    assert [r["event"]["message"] for r in rows()] == ["Next."]


def test_unrecorded_and_forced(logs, capsys):
    path = logs / "a"
    path.write_bytes(b'{"at":"bad"}\n' * 21)
    assert main([*CMD, "logs"]) == 0
    assert capsys.readouterr().out.count("Rejected.") == 20
    assert not Path("hournull-data/_ingested.jsonl").exists()
    path.write_bytes(b'{"msg":"ignored"}\n')
    assert main([*CMD, "--pack", "local", "logs"]) == 0
    assert "converted 1, unmatched 0" in capsys.readouterr().out


def test_attribute_path(logs, capsys):
    from hournull.ocsf import get_class

    cls = get_class("detection_finding")
    event = {
        "class_uid": cls.uid,
        "category_uid": 2,
        "activity_id": 1,
        "type_uid": cls.uid * 100 + 1,
        "time": 0,
        "severity_id": 1,
        "metadata": {"private-key": "private-value"},
    }
    (logs / "event").write_text(json.dumps(event))
    assert main([*CMD, "--pack", "ocsf-passthrough", "logs"]) == 0
    output = capsys.readouterr().out
    assert any(
        line.startswith("Rejected.") and "finding_info" in line for line in output.splitlines()
    )
    assert "private" not in output


def test_repeated_yaml_context(logs, capsys):
    path = Path("context.yaml")
    args = [*CMD, "--context", str(path)]
    path.write_text(
        "services: []\nchanges: []\nassets:\n"
        "  - &base {host: first, owner: team}\n"
        "  - {<<: *base, host: second}\n"
        "  - {<<: *base, host: server, owner: local}\n"
    )
    assert main(args) == 0
    capsys.readouterr()
    path.write_text(
        "services: []\nchanges: []\nassets:\n"
        + "".join(f"  - host: node{i}\n" for i in range(96))
        + "assets: []\n"
    )
    assert main(args) == 1
    message = capsys.readouterr().err
    assert (
        "The key 'assets' on line 100 repeats the one on line 3. Combine them into one." in message
    )
    result = (
        DuckDBBackend(Path("hournull-data"))
        .open_readonly()
        .run(TypedQuery("lookup_context", kind="asset", key="server"), Scope(datasets=("web",)))
    )
    assert [row["owner"] for row in result.rows] == ["local"]


def test_repeated_yaml_merges(logs, capsys):
    path = Path("context.yaml")
    path.write_text(
        "services: []\nchanges: []\nassets:\n"
        "  - <<: {owner: team}\n    <<: {host: server}\n"
        "    role: web\n    role: mail\n    unknown: private\n"
    )
    assert main([*CMD, "--context", str(path)]) == 1
    message = capsys.readouterr().err
    assert "The key '<<' on line 5 repeats the one on line 4. Combine them into one." in message
    assert "The key 'role' on line 7 repeats the one on line 6. Combine them into one." in message
    assert "assets[1].unknown" in message and "private" not in message

    path.write_text("services: []\nchanges: []\nassets:\n  - <<: {}\n    <<: invalid\n")
    assert main([*CMD, "--context", str(path)]) == 1
    message = capsys.readouterr().err
    assert (
        "The key '<<' on line 5 repeats the one on line 4. Combine them into one." in message
        and "YAML is invalid" in message
    )


def test_repeated_yaml_on_same_line(logs, capsys):
    path = Path("context.yaml")
    path.write_text(
        "services: []\nassets:\n  - {host: web, owner: ops, host: mail, owner: dev}\nchanges: []\n"
    )
    assert main([*CMD, "--context", str(path)]) == 1
    message = capsys.readouterr().err
    for key in ("host", "owner"):
        assert (
            f"The key '{key}' on line 3 repeats one on the same line. Combine them into one."
            in message
        )
