# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check file accounting, complete events and recovery through the command."""

import gzip
import json
from pathlib import Path

import pytest

from .paths import INGEST, TIMEOUT, WATCH, live, mutation, rows, run
from .samples import VERSION, dns


def counts(path, records, malformed, converted, unmatched, unrouted, produced, written, rejected):
    """Return the line that an import prints for a file with these totals."""
    assert records == malformed + converted + unmatched + unrouted
    assert produced == written + rejected
    return (
        f"{str(Path(path))!a} Records read {records}, malformed {malformed}, "
        f"converted {converted}, unmatched {unmatched}, unrouted {unrouted}. "
        f"Events produced {produced}, written {written}, rejected {rejected}."
    )


def test_file_totals_and_precision(tmp_path):
    whole = "2025-01-01T00:00:00Z"
    first = "2025-01-01T01:00:00.123001+01:00"
    last = "2025-01-01T00:00:00.123999Z"
    unrouted = json.dumps({"result": {"_raw": "{}", "sourcetype": "stream:http"}})
    (tmp_path / "export").write_text(unrouted + "\n" + unrouted)
    (tmp_path / "mixed").write_text(
        "\n".join(
            [
                dns("last", last),
                "{",
                "{}",
                dns("bad", "?"),
                dns("first", first),
                dns("whole", whole),
            ]
        )
    )
    output = run(tmp_path, *INGEST, "export", "mixed").splitlines()
    assert counts("mixed", 6, 1, 4, 1, 0, 4, 3, 1) in output
    assert (
        "Pack 'suricata-eve' Records read 4, malformed 0, converted 4, unmatched 0, unrouted 0. "
        "Events produced 4, written 3, rejected 1."
    ) in output
    assert (
        "Pack 'splunk-stream' Records read 2, malformed 0, converted 0, "
        "unmatched 0, unrouted 2. "
        "Events produced 0, written 0, rejected 0."
    ) in output
    assert counts("export", 2, 0, 0, 0, 2, 0, 0, 0) in output
    assert [
        (
            r["event"]["query"]["hostname"],
            r["time"],
            r["event"]["time"],
            r["event"]["metadata"]["original_time"],
        )
        for r in rows(tmp_path)
    ] == [
        ("whole", "2025-01-01T00:00:00.000000+00:00", 1735689600000, whole),
        ("first", "2025-01-01T00:00:00.123001+00:00", 1735689600123, first),
        ("last", "2025-01-01T00:00:00.123999+00:00", 1735689600123, last),
    ]


def test_validation(tmp_path):
    from hournull.ocsf import get_class

    uid = get_class("detection_finding").uid
    event = dict(
        class_uid=uid,
        category_uid=2,
        activity_id=1,
        type_uid=uid * 100 + 1,
        time=0,
        severity_id=1,
        metadata={"version": VERSION, "product": {"name": "test", "vendor_name": "test"}},
    )
    (tmp_path / "finding").write_text(json.dumps(event))
    output = run(tmp_path, *INGEST, "--pack", "ocsf-passthrough", "finding").splitlines()
    assert counts("finding", 1, 0, 1, 0, 0, 1, 0, 1) in output
    assert any(line.startswith("Rejected.") and "finding_info" in line for line in output)
    assert not rows(tmp_path)


def names(root):
    """Return the dataset and the host of every stored event."""
    return sorted((row["dataset"], row["event"]["query"]["hostname"]) for row in rows(root))


def test_dataset_boundaries(tmp_path):
    (tmp_path / "file").write_text(dns("same"))
    run(tmp_path, *INGEST, "file")
    run(tmp_path, "ingest", "--dataset", "other", "file")
    both = [("other", "same"), ("web", "same")]
    assert names(tmp_path) == both
    run(tmp_path, "datasets", "drop", "web", "--yes")
    assert names(tmp_path) == [("other", "same")]
    run(tmp_path, *INGEST, "file")
    assert names(tmp_path) == both


def test_late_pack(tmp_path):
    (tmp_path / "local").write_text('{"clock":"2025-01-01T00:00:00Z","note":"retained"}')
    output = run(tmp_path, *INGEST, "local")
    assert counts("local", 1, 0, 0, 1, 0, 0, 0, 0) in output.splitlines()
    assert not rows(tmp_path)
    packs = tmp_path / "packs"
    packs.mkdir()
    (packs / "local.yaml").write_text(f"""pack: local
version: 1
ocsf_version: "{VERSION}"
match: {{native: {{json_has_field: clock}}}}
routes:
  - class: base_event
    map:
      time: {{from: clock, parse: iso8601}}
      message: {{from: note}}
""")
    output = run(tmp_path, *INGEST, "local")
    assert counts("local", 1, 0, 1, 0, 0, 1, 1, 0) in output.splitlines()
    assert [r["event"]["message"] for r in rows(tmp_path)] == ["retained"]


def test_watched_files(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    original = logs / "original"
    data = (dns("a") + "\n" + dns("b") + "\n").encode()
    original.write_bytes(data)
    growing = logs / "growing"
    growing.write_bytes((dns("c") + "\n").encode())
    with live(tmp_path, *WATCH, hook=mutation("path") or "rotate") as (process, until):
        until("originals ready")
        assert names(tmp_path) == [("web", n) for n in "abc"]
        original.rename(logs / "renamed")
        (logs / "copy").write_bytes(data)
        (logs / "compressed").write_bytes(gzip.compress(data))
        with growing.open("ab") as stream:
            stream.write((dns("late") + "\n").encode())
        output = until("rotation complete")
        assert names(tmp_path) == [("web", n) for n in "abc"], (
            "A watched line was lost or repeated."
        )
        for name in ["renamed", "copy", "compressed", "growing"]:
            line = counts(Path("logs") / name, 0, 0, 0, 0, 0, 0, 0, 0)
            reason = (
                "has grown since it was read. hournull did not import it. "
                "Put the added lines in a file of their own"
                if name == "growing"
                else "was already read"
            )
            assert output[output.index(line) + 1] == f"This file {reason}."
        process.stdin.write("stop\n")
        process.stdin.flush()
        assert process.wait(timeout=TIMEOUT) == 0


@pytest.mark.parametrize(
    "point", ["fail_partial", "fail_complete", "crash_partial", "crash_complete"]
)
def test_watched_journal(tmp_path, point):
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "prior").write_text(dns("prior"))
    journal = tmp_path / "hournull-data" / "_ingested.jsonl"
    with live(tmp_path, *WATCH, hook=point) as (process, until):
        until("Bytes written")
        before = journal.read_bytes()
        (logs / "next").write_text(dns("one") + "\n" + dns("two"))
        if point.startswith("fail"):
            output = until("commit failed")
            assert point in output
            assert journal.read_bytes() == before
            assert names(tmp_path) == [("web", "prior")]
            process.stdin.write("retry\n")
            process.stdin.flush()
            until("Bytes written")
            process.stdin.write("stop\n")
            process.stdin.flush()
            assert process.wait(timeout=TIMEOUT) == 0
        else:
            until(point)
            assert process.wait(timeout=TIMEOUT) == 77
    if point.startswith("crash"):
        after = journal.read_bytes()
        assert after.startswith(before) and len(after) > len(before)
        assert after.endswith(b"\n") == (point == "crash_complete")
        assert names(tmp_path) == [("web", "prior")]
        output = run(tmp_path, *INGEST, "logs")
        if point == "crash_complete":
            assert counts(Path("logs") / "next", 0, 0, 0, 0, 0, 0, 0, 0) in output.splitlines()
        else:
            assert counts(Path("logs") / "next", 2, 0, 2, 0, 0, 2, 2, 0) in output.splitlines()
    assert names(tmp_path) == [("web", n) for n in ("one", "prior", "two")]
    assert len(journal.read_bytes().splitlines()) == 2


def test_interrupted_compaction(tmp_path):
    logs = tmp_path / "logs"
    logs.mkdir()
    with live(tmp_path, *WATCH, hook="watch") as (process, until):
        for name in ("one", "two"):
            (logs / name).write_text(dns(name))
            until("Bytes written")
            process.stdin.write("retry\n" if name == "one" else "stop\n")
            process.stdin.flush()
        assert process.wait(timeout=TIMEOUT) == 0
    store = tmp_path / "hournull-data"
    old = set(store.rglob("part-*.parquet"))
    assert len(old) == 2
    assert "compact" in run(tmp_path, *WATCH, hook="compact", status=77)
    assert set(store.rglob("part-*.parquet")) == old
    assert len(list(store.rglob("merged-*.parquet"))) == 1
    expected = [("web", "one"), ("web", "two")]
    assert names(tmp_path) == expected
    run(tmp_path, *INGEST, "logs")
    assert not list(store.rglob("part-*.parquet"))
    assert names(tmp_path) == expected
