# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that keys are built and compared without other changes to a question file."""

import json
from dataclasses import replace

import duckdb
import pytest
import yaml

from hournull.bench.keys import check_keys
from hournull.bench.questions import load_questions
from hournull.config.schema import Scope
from hournull.store.reader import Reader


def keys(path):
    return yaml.safe_load(path.read_bytes())["keys"]


def test_reference_budget(folder, put, question, command, monkeypatch):
    question("budget", dataset="local")
    put("local")
    scopes = []
    original = Reader._instance

    def capture(reader, scope):
        scopes.append(scope)
        return original(reader, scope)

    monkeypatch.setattr(Reader, "_instance", capture)
    status, out = command("build")
    assert scopes[0].max_seconds > Scope().max_seconds
    assert status == 0, out
    reader = Reader(folder.parent / "hournull-data", "clean", None)
    for value, kind in [("192.0.2.1", "ip_set"), (r"C:\absent", "value_set")]:
        assert not reader.value_exists(value, kind, ["local"])
        assert scopes[-1].max_seconds == scopes[0].max_seconds

    def expired(reader, scope):
        return original(reader, replace(scope, max_seconds=0))

    monkeypatch.setattr(Reader, "_instance", expired)
    status, out = command("build")
    assert status == 1 and "budget" in out and "exceeded" in out


@pytest.mark.parametrize("existing", [1, 2])
def test_edit_during_build(put, question, command, monkeypatch, existing):
    put("local")
    path = question("a", dataset="local", wording="Old words?", keys={"default": existing})
    if existing == 1:
        assert command("build") == (0, "")
    later = question("b", dataset="local", keys={"default": 9})
    edited = path.read_bytes().replace(b"Old words?", b"New words?")
    original = Reader._instance

    def save_edit(reader, scope):
        monkeypatch.setattr(Reader, "_instance", original)
        path.write_bytes(edited)
        return original(reader, scope)

    monkeypatch.setattr(Reader, "_instance", save_edit)
    status, out = command("build")
    assert path.read_bytes() == edited
    assert keys(later) == {"default": 1}
    assert status == 1 and path.name in out
    assert "changed while its keys were being built" in out and "again" in out


def test_refuse_damaged_document(put, question, command):
    put()
    path = question("guard")
    extra = b"keys: &k {default: 8}\r\nnote: *k"
    original = path.read_bytes() + extra
    path.write_bytes(original)
    status, out = command("build")
    assert status == 1 and "guard" in out
    assert path.read_bytes() == original


def test_keys_recomputed_per_dataset_profile(put, question, command):
    put()
    put("botsv1-winsec", "Alpha")
    put("other", "Outside")
    cases = [
        ("hosts", "host_set", "select host from context", ["beta"], ["alpha", "beta"]),
        ("users", "identity_set", "select ' Me ' from events", ["me"], ["me"]),
        ("ips", "ip_set", "select '::ffff:192.0.2.1' from events", ["192.0.2.1"], ["192.0.2.1"]),
        ("strings", "value_set", "select unnest([' Ab ',NULL,'Ab'])", ["Ab"], ["Ab"]),
        ("empty", "value_set", "select host from events where false", [], []),
        (
            "order",
            "ordered_list",
            "select host from events order by host desc",
            ["beta"],
            ["beta", "alpha"],
        ),
        (
            "first",
            "timestamp",
            "select timestamptz '2000-01-01 03:00:00+03'",
            "2000-01-01T00:00:00Z",
            "2000-01-01T00:00:00Z",
        ),
        ("number", "count", "select count(*) from events", 1, 2),
        ("zero", "count", "select 1 where false", 0, 0),
        ("flag", "boolean", "select count(*)>1 from events", False, True),
        ("unknown", "count", "select 1 where false", "unanswerable", "unanswerable"),
    ]
    files = {
        question(name, kind, sql, unanswerable=name == "unknown"): {
            "default": first,
            "windows-security": second,
        }
        for name, kind, sql, first, second in cases
    }
    assert command("build") == (0, "")
    assert {path: keys(path) for path in files} == files
    before = {path: path.read_bytes() for path in files}
    assert command("build") == (0, "")
    assert {path: path.read_bytes() for path in files} == before


def test_skip_keeps_key_and_format(put, question, command):
    put()
    path = question(keys={"default": 9, "windows-security": 7})
    prefix = path.read_bytes().split(b"reference_query:")[0]
    prefix += (
        b"reference_query: |  # query\r\n  select count(*)\r\n  from events\r\nkeys: # keep\r\n  "
    )
    suffix = b"\r\n# next\r\nneeds_sql: true\r\n"
    path.write_bytes(prefix + b"default: 9\r\n  windows-security: 7" + suffix)
    status, out = command("build")
    assert status == 0 and "windows-security" in out
    assert keys(path) == {"default": 1, "windows-security": 7}
    assert path.read_bytes().startswith(prefix) and path.read_bytes().endswith(suffix)


@pytest.mark.parametrize(
    ("kind", "sql", "missing", "key"),
    [
        ("count", "select 1,2 where false", False, 1),
        ("count", "select * from range(2)", False, 1),
        ("timestamp", "select now() where false", False, "2000-01-01T00:00:00Z"),
        ("timestamp", "select 'bad'", False, "2000-01-01T00:00:00Z"),
        ("ip_set", "select 'invalid'", False, []),
        ("count", "select null", False, 1),
        ("count", "select true", False, 1),
        ("count", "select 2::double", False, 1),
        ("count", "select 2::decimal", False, 1),
        ("host_set", "select ['host']", False, []),
        ("count", "select 1", True, "unanswerable"),
        ("boolean", "select false where false", False, False),
    ],
)
def test_invalid_query(put, question, command, kind, sql, missing, key):
    put()
    question("broken", kind, sql, unanswerable=missing, keys={"default": key})
    for action in ("build", "check"):
        status, out = command(action)
        assert status == 1 and "broken" in out
        if action == "check":
            assert ("disputed" in out) == (missing or ("where false" in sql and kind != "count"))
            if missing:
                assert "returned 1" in out


def test_disputes(folder, put, question, command):
    put()
    question(
        "matches", "host_set", "select host from context", keys={"default": [" BETA.", "beta"]}
    )
    question("differs", keys={"default": 5})
    question("absent", "boolean", "select true where false", keys={"default": True})
    question(
        "instant",
        "timestamp",
        "select timestamp '2000-01-01 00:00:00'",
        keys={"default": "2000-01-01T01:00:00+01:00"},
    )
    status, out = command("check")
    assert status == 1 and "differs" in out and "5" in out and "returned 1" in out
    assert "absent" in out and "no rows" in out
    assert "matches" not in out and "instant" not in out
    snap = folder.parent / "snapshot.json"
    snap.write_text(json.dumps([]))
    disputes = check_keys(load_questions(folder), folder.parent / "hournull-data", snap)
    assert {d.question_id: d.answer for d in disputes} == {
        "matches": [],
        "differs": 0,
        "absent": "no rows",
    }


def test_machine_timezone(put, question, command, monkeypatch):
    put()
    path = question(kind="timestamp", query="select '2000-01-01 00:00:00'::timestamptz")
    connect = duckdb.connect

    def local():
        db = connect()
        db.execute("SET TimeZone='America/New_York'")
        return db

    monkeypatch.setattr(duckdb, "connect", local)
    assert command("build")[0] == 0
    assert keys(path)["default"] == "2000-01-01T00:00:00Z"


def test_distinct_instants(put, question, command):
    put()
    path = question(
        kind="timestamp",
        query="select timestamp_ns '2000-01-01 00:00:00.123456789'",
        keys={"default": "2000-01-01T01:00:00.123456788+01:00"},
    )
    status, out = command("check")
    assert status == 1 and "disputed" in out
    assert command("build")[0] == 0
    assert keys(path)["default"] == "2000-01-01T00:00:00.123456789Z"


def test_blank_keys(put, question, command):
    put("local")
    path = question(dataset="local")
    path.write_bytes(path.read_bytes() + b"keys:\n")
    assert "keys.default is required" in command("check")[1]
    assert command("build") == (0, "")
    assert keys(path) == {"default": 1}


def test_shared_question_mode(put, question, command):
    from stat import S_IMODE

    put("local")
    path = question(dataset="local")
    path.chmod(0o644)
    mode = S_IMODE(path.stat().st_mode)
    assert command("build") == (0, "")
    assert S_IMODE(path.stat().st_mode) == mode
