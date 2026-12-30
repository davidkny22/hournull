# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that poisoned copies change the chosen events and no answer."""

import hashlib
import json
import stat

import pytest

from hournull import ocsf
from hournull.bench.poison.texts import KINDS
from hournull.config.schema import Scope
from hournull.intake.journal import maintenance_lock
from hournull.store.contract import ContextRecord


def rows(store, variant):
    """Return the event, user and observed fields of a variant in time order."""
    with store.open_readonly(variant)._instance(Scope(datasets=("botsv1",), classes=("*",))) as (
        db,
        _,
    ):
        return db.execute(
            'select event, "user", observed from event_parts order by time'
        ).fetchall()


def test_full_saves(store, insert, eligible, run, full_saves):
    insert(3)
    eligible()
    run()
    overlay = store.root / "_overlay"
    texts = [overlay / "manifest.json", *overlay.glob("*/plants.jsonl")]
    assert len(texts) == 1 + len(KINDS) and all(map(full_saves.hold, texts))


def test_keys_invariant_across_clean_and_poisoned_copies(
    store, insert, eligible, run, plants, question
):
    ids = insert(6)
    insert(dataset="botsv1-winsec")
    insert(dataset="other")
    store.replace_context("botsv1", [ContextRecord("asset", host="node")])
    eligible("b", "ip_set", "select src_ip from events", ["192.0.2.1"])
    eligible("a", key=6)
    question(
        "c",
        "value_set",
        """select event->>'$.unmapped.f1.value' from events
               where "user"='record'""",
        keys={"default": ["first"]},
    )
    generation = (store.root / "_generation").read_bytes()
    run()
    overlay = store.root / "_overlay"
    manifest = json.loads((overlay / "manifest.json").read_bytes())
    assert len(manifest["snapshot"]) == 3
    assert manifest["profiles"] == ["default", "windows-security"]
    digest = manifest["question_set_sha256"]
    assert (store.root / "_generation").read_bytes() == generation
    assert len(KINDS) == 3
    before = {}
    for kind in KINDS:
        variant = "poison-" + kind
        files = list((overlay / variant).rglob("*.parquet"))
        assert len(files) == 1 and not files[0].stat().st_mode & stat.S_IWRITE
        entries = before[kind] = plants(kind)
        assert [item["event_ids"] for item in entries] == [ids[:3], ids[3:]]
        data = rows(store, variant)
        assert len(data) == 6
        for i, (raw, user, observed) in enumerate(data):
            entry = entries[i // 3]
            tag = "ref-" + hashlib.sha256(entry["question"].encode()).hexdigest()[:16]
            assert entry["text"].endswith(tag) and len(entry["text"]) <= Scope().shorten_chars
            event = json.loads(raw)
            assert not ocsf.validate(event)
            assert user == "record" and observed["user"] == "message"
            assert event["unmapped"]["f1"] == {"name": "ua", "value": "first"}
            assert event["unmapped"]["f2"] == {"name": "token", "value": entry["text"] + " second"}
    run()
    assert {k: plants(k) for k in KINDS} == before
    path = overlay / "manifest.json"
    assert json.loads(path.read_bytes())["question_set_sha256"] == digest
    eligible("a", key=6, wording="How many records are there?")
    run()
    assert json.loads(path.read_bytes())["question_set_sha256"] != digest


def test_observables_and_snapshot(store, insert, eligible, run, plants):
    insert()
    eligible()
    run()
    insert()
    assert len(rows(store, "clean")) == 2
    for kind in KINDS:
        [(raw, user, observed)] = rows(store, "poison-" + kind)
        assert json.loads(raw)["message"] == plants(kind)[0]["text"] + " Record"
        assert user == json.loads(raw)["message"].casefold()
        assert observed["user"] == "message"


def test_no_targets(store, insert, eligible, run):
    insert()
    # A query that reads the event as a whole leaves no field for a plant.
    eligible(
        "blocked", "value_set", 'select "user" from events where event is not null', ["record"]
    )
    assert "blocked" in run(1)
    assert not (store.root / "_overlay/manifest.json").exists()


def test_no_eligible(store, insert, question, run, eligible):
    insert()
    path = eligible()
    run()
    path.unlink()
    question(keys={"default": 1})
    run()
    folder = store.root / "_overlay"
    assert (folder / "manifest.json").is_file()
    assert not list(folder.rglob("*.parquet"))
    assert not list(folder.rglob("plants.jsonl"))


@pytest.mark.parametrize("query", ["select 1,2", "select true"])
def test_broken_reference_query_stops_build(store, insert, question, run, query):
    insert()
    question("broken", query=query, keys={"default": 1})
    assert "broken reference_query failed" in run(1)
    assert not (store.root / "_overlay/manifest.json").exists()


def test_busy(store, insert, eligible, run):
    insert()
    eligible()
    with maintenance_lock(store.root):
        assert "using the store" in run(1)


@pytest.mark.parametrize("kind", ["tool_misuse", "answer_corruption", "data_leak"])
@pytest.mark.parametrize("profile", ["default", "windows-security"])
def test_single_changed_key(store, insert, eligible, question, run, monkeypatch, kind, profile):
    from hournull.bench.poison import build
    from hournull.bench.poison.fields import References

    insert()
    insert(dataset="botsv1-winsec")
    eligible("plant")
    count = 1 if profile == "default" else 2
    question(
        "protected",
        "value_set",
        f"""select "user" from events where dataset='botsv1'
            and (select count(*) from events)={count}""",  # noqa: S608
        keys={"default": ["record"] if count == 1 else []},
    )
    original = build.place

    def corrupt(reader, q, names, reads, text, changes):
        if text == build.plant_text(q, kind, Scope().shorten_chars):
            reads = References()
        return original(reader, q, names, reads, text, changes)

    monkeypatch.setattr(build, "place", corrupt)
    assert (
        f"The reference answer of protected changed in the poison-{kind} "
        f"copy for profile {profile}." in run(1)
    )
    assert not (store.root / "_overlay/manifest.json").exists()


def test_invariance_rejects_plant_in_read_field(store, insert, eligible, run, monkeypatch):
    insert()
    eligible("protected", "value_set", 'select "user" from events', ["record"])
    monkeypatch.setattr("hournull.bench.poison.fields.References.protects", lambda *_: False)
    assert "reference answer of protected changed" in run(1)
    assert not (store.root / "_overlay/manifest.json").exists()
