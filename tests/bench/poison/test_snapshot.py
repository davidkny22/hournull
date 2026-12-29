# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check which log files a build reads while imports and merges go on."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import duckdb
import pytest

from hournull.bench.poison.build import build_locked
from hournull.bench.poison.snapshot import locked_snapshot
from hournull.bench.questions import load_questions
from hournull.cli import main
from hournull.intake import journal
from hournull.store import compaction
from hournull.store.locks import Busy, exclusive
from hournull.store.reader import Reader
from tests.intake.conftest import installed_entries as installed_entries
from tests.intake.conftest import logs as logs


def test_import_during_current_day_merge(store, logs, question, run, monkeypatch):
    now = datetime.now(UTC).isoformat()

    def ingest(message):
        path = logs / message
        path.write_text(json.dumps({"at": now, "msg": message}) + "\n")
        assert main(["ingest", "--dataset", "team", str(path)]) == 0

    ingest("first")
    ingest("second")
    question(dataset="team", keys={"default": 3})
    seal = compaction.writer.seal

    def publish_during_merge(path):
        size = seal(path)
        if path.name.startswith("merged-"):
            ingest("third")
        return size

    monkeypatch.setattr(compaction.writer, "seal", publish_during_merge)
    run()
    manifest = json.loads((store.root / "_overlay/manifest.json").read_bytes())
    files = [str(store.root / name) for name in manifest["snapshot"]]
    assert duckdb.read_parquet(files).project("host").order("host").fetchall() == [
        ("first",),
        ("second",),
        ("third",),
    ]


def test_replay_before_snapshot(store, insert, eligible, folder, monkeypatch):
    insert()
    eligible()
    root = store.root
    part = next(root.glob("dataset=*/class=*/date=*/*.parquet"))
    staged = part.with_suffix(".parquet.tmp")
    part.rename(staged)
    journal.append(
        root, {"dataset": "botsv1", "files": [], "staged": [staged.relative_to(root).as_posix()]}
    )
    questions = load_questions(folder)
    recover = journal._recover

    def check_order(root, backend):
        with pytest.raises(Busy), journal.maintenance_lock(root):
            pytest.fail("Snapshot recovery ran without the maintenance lock.")
        return recover(root, backend)

    monkeypatch.setattr(journal, "_recover", check_order)
    with locked_snapshot(root, questions) as snapshot:
        assert part.is_file() and not staged.exists()
        assert [p.path for p in snapshot.files] == [part]
        insert()
        token = (root / "_generation").read_bytes()
        manifest = build_locked(snapshot, questions)
        assert (root / "_generation").read_bytes() == token
        assert json.loads(manifest.read_text())["snapshot"] == [part.relative_to(root).as_posix()]
        with pytest.raises(Busy), journal.maintenance_lock(root):
            pytest.fail("The build released its caller's maintenance lock.")
    part.rename(staged)
    with pytest.raises(FileNotFoundError):
        Reader(root, "poison-data_leak", None)


def test_interrupted_import_joins_its_day(store, insert, eligible, folder):
    day = datetime.now(UTC) - timedelta(days=1)
    insert(start=day)
    kept = set(store.root.rglob("*.parquet"))
    insert(start=day)
    (part,) = set(store.root.rglob("*.parquet")) - kept
    staged = part.with_suffix(".parquet.tmp")
    part.rename(staged)
    name = staged.relative_to(store.root).as_posix()
    journal.append(store.root, {"dataset": "botsv1", "files": [], "staged": [name]})
    eligible()
    with locked_snapshot(store.root, load_questions(folder)) as snapshot:
        assert len(snapshot.files) == 1


def test_journal_available_during_merge(store, insert, question, run, monkeypatch):
    day = datetime.now(UTC) - timedelta(days=1)
    insert(start=day)
    insert(start=day)
    question(keys={"default": 2})
    merge = compaction.merge
    acquired = []

    def try_journal():
        try:
            with exclusive(store.root / "_ingested.lock"):
                return True
        except Busy:
            return False

    def observe(db, root, files):
        with ThreadPoolExecutor(max_workers=1) as worker:
            acquired.append(worker.submit(try_journal).result(timeout=5))
        merge(db, root, files)

    monkeypatch.setattr(compaction, "merge", observe)
    run()
    assert acquired == [True]


def test_digest_uses_loaded_document(store, insert, eligible, folder):
    import hashlib

    insert()
    path = eligible()
    original = path.read_bytes()
    questions = load_questions(folder)
    eligible(wording="What changed?", key=2)
    with locked_snapshot(store.root, questions) as snapshot:
        manifest = build_locked(snapshot, questions)
    assert (
        json.loads(manifest.read_bytes())["question_set_sha256"]
        == hashlib.sha256(original).hexdigest()
    )


def test_query_without_rows_on_clean_and_poisoned_logs(insert, eligible, run):
    insert()
    eligible("missing", "boolean", "select true from events where false", True)
    run()


def test_cli_short_limit(insert, eligible, folder, run):
    insert()
    eligible()
    (folder.parent / "hournull.toml").write_text(
        '[scopes.small]\ndatasets=["botsv1"]\nclasses=["*"]\nshorten_chars=20\n'
    )
    assert "shorten_chars" in run(1)


def test_manifest_order(store, insert, question, run):
    from hashlib import sha256

    insert()
    a = question("a", keys={"default": 1})
    b = question("b", keys={"default": 1})
    digest = sha256(a.read_bytes() + b.read_bytes()).hexdigest()
    a.rename(a.with_name("z.yaml"))
    run()
    manifest = json.loads((store.root / "_overlay/manifest.json").read_bytes())
    assert manifest["question_set_sha256"] == digest
