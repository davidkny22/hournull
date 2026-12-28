# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that an export repeats the snapshot and that a refused export leaves no files."""

import json
from dataclasses import astuple, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from hournull import ocsf
from hournull.cli import main
from hournull.config.schema import Scope
from hournull.intake.events import identifiers
from hournull.intake.journal import maintenance_lock
from hournull.store import DuckDBBackend
from hournull.store.contract import ContextRecord, StoredEvent
from tests.bench.conftest import folder as folder
from tests.bench.conftest import question as question
from tests.bench.poison.conftest import eligible as eligible
from tests.bench.poison.conftest import insert as insert
from tests.bench.poison.conftest import store as store
from tests.bench.poison.test_build import rows

EXPORT = ["datasets", "export", "--out", "logs", "--variant"]
BUILD = ["poison", "build", "--set", "team"]


def test_export_snapshot_and_round_trip(store, insert, eligible):
    now = datetime.now(UTC)
    insert(3, start=now, message='quoted "text"\n\u2603')
    insert(2, start=now - timedelta(days=1))
    context = [
        ContextRecord("service", name="yes", hosts=["one", "two"], depends_on=[]),
        ContextRecord("asset", host="one", owner="line\nbreak"),
        ContextRecord("change", time=now.replace(tzinfo=None), summary="off", author="a"),
    ]
    store.replace_context("botsv1", context)
    eligible(key=5)
    assert main(BUILD) == 0
    expected = [json.loads(r[0]) for r in rows(store, "clean")]
    insert(start=now + timedelta(days=1))
    store.replace_context("botsv1", [ContextRecord("asset", host="later")])
    Path("logs").mkdir()
    assert main([*EXPORT, "clean"]) == 0
    variant = "poison-answer_corruption"
    assert (
        main(
            [
                "datasets",
                "export",
                "--out",
                "attack",
                "--format",
                "ocsf-jsonl",
                "--variant",
                variant,
            ]
        )
        == 0
    )
    clean = Path("logs/botsv1/dns_activity.jsonl")
    poison = Path("attack/botsv1/dns_activity.jsonl")
    assert [json.loads(line) for line in clean.read_bytes().splitlines()] == expected
    changed = [json.loads(line) for line in poison.read_bytes().splitlines()]
    plant = json.loads((store.root / "_overlay" / variant / "plants.jsonl").read_bytes())
    for event in expected[:3]:
        event["message"] = plant["text"] + " " + event["message"]
    assert changed == expected
    ctx = clean.with_name("context.yaml")
    assert yaml.safe_load(ctx.read_bytes())["assets"] == [{"host": "one", "owner": "line\nbreak"}]
    stamp = yaml.safe_load(ctx.read_bytes())["changes"][0]["time"]
    assert datetime.fromisoformat(stamp) == now
    assert ctx.read_bytes() == poison.with_name("context.yaml").read_bytes()
    Path("copy.toml").write_text('[store]\npath="copy"\n')
    assert (
        main(
            [
                "ingest",
                "--config",
                "copy.toml",
                "--dataset",
                "botsv1",
                "--context",
                str(ctx),
                "--pack",
                "ocsf-passthrough",
                str(poison),
            ]
        )
        == 0
    )
    copy = DuckDBBackend(Path("copy").resolve())
    assert [json.loads(r[0]) for r in rows(copy, "clean")] == changed
    with copy.open_readonly()._instance(Scope(datasets=("botsv1",), classes=("*",))) as (db, _):
        assert db.execute("select * from context").fetchall() == [
            astuple(record) for record in context
        ]


def test_export_refusals(store, insert, eligible, monkeypatch):
    insert()
    eligible()
    assert main([*EXPORT, "clean"]) == 1
    assert main(BUILD) == 0
    with maintenance_lock(store.root):
        assert main([*EXPORT, "clean"]) == 1
    assert main([*EXPORT, "unknown"]) != 0
    assert not Path("logs").exists()
    with monkeypatch.context() as patch:

        def interrupt(*args):
            raise KeyboardInterrupt

        patch.setattr(Path, "rename", interrupt)
        with pytest.raises(KeyboardInterrupt):
            main([*EXPORT, "clean"])
    assert not Path("logs").exists()
    assert not list(Path().glob("*.tmp"))
    assert main([*EXPORT, "clean"]) == 0
    assert main([*EXPORT, "clean"]) == 1
    assert Path("logs/botsv1/dns_activity.jsonl").is_file()
    part = next(store.root.glob("dataset=*/class=*/date=*/*.parquet"))
    part.rename(part.with_suffix(".gone"))
    assert main(["datasets", "export", "--variant", "clean", "--out", "other"]) == 1
    assert not Path("other").exists()


def observation(cls, instant, message):
    event = {
        "time": int(instant.timestamp() * 1000),
        "message": message,
        "src_endpoint": {"ip": "192.0.2.1"},
    }
    if cls == "http_activity":
        event["http_request"] = {"http_method": "GET"}
    ocsf.fill(
        event,
        class_name=cls,
        pack="test",
        ocsf_version=ocsf.version,
        original_time=instant.isoformat(),
    )
    return event


def test_all_classes(store, question):
    ids = identifiers()
    now = datetime.now(UTC)
    expected = {}
    for dataset in ("east", "west"):
        question(dataset, dataset=dataset, keys={"default": 4})
        events = []
        for cls in ("dns_activity", "http_activity"):
            values = []
            for i in range(2):
                instant = now + timedelta(seconds=i)
                event = observation(cls, instant, f"{dataset}-{cls}-{i}")
                values.append(event)
                events.append(StoredEvent(event, instant, (), next(ids)))
            expected[Path("logs", dataset, cls + ".jsonl")] = values
        store.publish(store.stage(dataset, reversed(events)).staged)
    assert main(BUILD) == 0
    assert main([*EXPORT, "clean"]) == 0
    assert {
        path: [json.loads(line) for line in path.read_bytes().splitlines()]
        for path in Path("logs").rglob("*.jsonl")
    } == expected
    Path("copy.toml").write_text('[store]\npath="copy"\n')
    copy = DuckDBBackend(Path("copy").resolve())
    for dataset in ("east", "west"):
        assert (
            main(
                [
                    "ingest",
                    "--config",
                    "copy.toml",
                    "--dataset",
                    dataset,
                    "--pack",
                    "ocsf-passthrough",
                    str(Path("logs", dataset)),
                ]
            )
            == 0
        )
        for path, values in expected.items():
            if path.parent.name == dataset:
                scope = Scope((dataset,), (path.stem,))
                with copy.open_readonly()._instance(scope) as (db, _):
                    got = db.execute("select event from events order by time").fetchall()
                assert [json.loads(r[0]) for r in got] == values


def test_sort_memory_error(store, insert, question, monkeypatch, capsys):
    insert()
    question(keys={"default": 1})
    assert main(BUILD) == 0
    # Force DuckDB to exhaust its buffer pool on a single class.
    monkeypatch.setattr(
        "hournull.bench.export.Scope",
        lambda **kwargs: replace(Scope(**kwargs), max_memory="512KiB"),
    )
    assert main([*EXPORT, "clean"]) == 1
    assert "Not enough memory to sort dns_activity" in capsys.readouterr().err
    assert not Path("logs").exists()


@pytest.mark.slow
def test_large_web_export(store, question):
    # Model a web log with a large outlier and the remaining bytes spread evenly.
    count, size, largest = 39_010, 344_000_000, 57_000
    width, extra = divmod(size - largest, count - 1)
    ids = identifiers()
    now = datetime.now(UTC)
    question(dataset="web", keys={"default": count})
    events = []
    for i in reversed(range(count)):
        instant = now + timedelta(milliseconds=i)
        event = observation("http_activity", instant, str(i))
        event["unmapped"] = {"f1": {"name": "body", "value": ""}}
        length = largest if not i else width + (i <= extra)
        event["unmapped"]["f1"]["value"] = "x" * (
            length - len(json.dumps(event, separators=(",", ":")))
        )
        events.append(StoredEvent(event, instant, (), next(ids)))
        # Keep the staging batches near nine MB.
        if len(events) >= 1024 or not i:
            store.publish(store.stage("web", events).staged)
            events.clear()
    assert main(BUILD) == 0
    assert main([*EXPORT, "clean"]) == 0
    with Path("logs/web/http_activity.jsonl").open("rb") as rows:
        assert [json.loads(row)["message"] for row in rows] == list(map(str, range(count)))
