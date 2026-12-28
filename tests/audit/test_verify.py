# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import errno
import json
from datetime import UTC, datetime
from hashlib import sha256
from uuid import uuid4

import pytest
import rfc8785

from hournull.cli import main

from .support import records, write


def check(root):
    return main(["audit", "verify", "--dir", str(root)])


def test_day(tmp_path, capsys):
    write(tmp_path, 30)
    (path,) = tmp_path.glob("*.jsonl")
    events = records(tmp_path)
    assert len(events) == 30
    last = events[-1]
    assert "planted" not in last["api"]["response"]["data"]
    config = tmp_path / "config.toml"
    config.write_text('[server]\naudit_dir="."')
    assert main(["--config", str(config), "audit", "verify"]) == 0
    out = capsys.readouterr().out
    assert "Verified events in the chain: 30." in out
    assert last["attestation_list"][0]["fingerprint"]["value"] in out
    assert (
        datetime.fromtimestamp(last["time"] / 1000, UTC).isoformat(timespec="milliseconds") in out
    )
    with path.open("ab") as stream:
        stream.write(b"{")
    assert check(tmp_path) == 0
    assert "unfinished" in capsys.readouterr().out


def resign(event):
    entry = event["attestation_list"][0]
    fp = entry.pop("fingerprint")
    fp["value"] = sha256(rfc8785.dumps(event)).hexdigest()
    entry["fingerprint"] = fp


@pytest.mark.parametrize(
    ("change", "line"),
    [
        ("edit", 3),
        ("insert", 3),
        ("delete", 3),
        ("swap", 3),
        ("genesis", 1),
        ("gap", 3),
        ("uid", 3),
        ("installation", 3),
        ("type", 3),
        ("algorithm", 3),
        ("invalid", 3),
    ],
)
def test_first_break(tmp_path, capsys, change, line):
    write(tmp_path, 5)
    (path,) = tmp_path.glob("*.jsonl")
    events = records(tmp_path)
    entry = events[2]["attestation_list"][0]
    match change:
        case "edit":
            events[2]["actor"]["application"]["name"] = "private"
        case "insert":
            events.insert(2, events[1])
        case "delete":
            del events[2]
        case "swap":
            events[2], events[3] = events[3], events[2]
        case "genesis":
            events[0]["attestation_list"][0]["prev_event"] = entry["prev_event"]
            resign(events[0])
        case "gap":
            del entry["prev_event"]
            resign(events[2])
        case "uid" | "type":
            key = "uid" if change == "uid" else "type_uid"
            entry["prev_event"][key] = "wrong" if change == "uid" else 0
            resign(events[2])
        case "installation":
            entry["chain_uid"] = str(uuid4())
            resign(events[2])
        case "algorithm":
            entry["fingerprint"]["algorithm_id"] = 0
        case "invalid":
            events[2] = {}
    path.write_bytes(b"".join(json.dumps(event).encode() + b"\n" for event in events))
    assert check(tmp_path) == 1
    err = capsys.readouterr().err
    assert path.name in err and f"line {line}." in err
    assert "Expected" in err and "Found" in err and "private" not in err
    if change == "installation":
        assert "installation ID" in err
    if change in ("delete", "insert", "swap"):
        assert events[1]["attestation_list"][0]["fingerprint"]["value"] in err
        assert events[2]["attestation_list"][0]["prev_event"]["fingerprint"]["value"] in err


def test_installation_file(tmp_path, capsys):
    write(tmp_path, 4)
    warning = "The installation ID could not be checked because the file chain_uid is missing."
    count = "Verified events in the chain: 4."
    assert check(tmp_path) == 0
    out = capsys.readouterr().out
    assert count in out and warning not in out
    uid = tmp_path / "chain_uid"
    uid.unlink()
    assert check(tmp_path) == 0
    assert capsys.readouterr().out.splitlines()[:2] == [warning, count]
    assert not uid.exists()


def test_changed_installation_without_file(tmp_path, capsys):
    write(tmp_path, 4)
    (tmp_path / "chain_uid").unlink()
    (path,) = tmp_path.glob("*.jsonl")
    log = records(tmp_path)
    log[2]["attestation_list"][0]["chain_uid"] = str(uuid4())
    resign(log[2])
    path.write_bytes(b"".join(json.dumps(event).encode() + b"\n" for event in log))
    assert check(tmp_path) == 1
    err = capsys.readouterr().err
    assert f"{path.name}, line 3." in err and "installation ID" in err


def test_missing_folder(tmp_path, capsys):
    missing = tmp_path / "missing"
    assert check(missing) == 1
    assert "audit folder does not exist" in capsys.readouterr().err
    assert not missing.exists()


@pytest.mark.parametrize(
    "failure", [PermissionError("No write access."), OSError(errno.EROFS, "Read-only filesystem.")]
)
def test_archived_folder(tmp_path, monkeypatch, capsys, failure):
    from pathlib import Path

    write(tmp_path, 2)
    opened = Path.open

    def readonly(self, mode="r", *args, **kwargs):
        if self == tmp_path / "audit.lock" and mode == "a+b":
            raise failure
        return opened(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", readonly)
    assert check(tmp_path) == 0
    assert "Verified events in the chain: 2." in capsys.readouterr().out


def test_readonly_archive_lock(tmp_path, capsys):
    import os
    import stat

    if getattr(os, "geteuid", lambda: None)() == 0:
        pytest.skip("Root is not bound by file modes.")
    write(tmp_path, 2)
    lock = tmp_path / "audit.lock"
    mode = lock.stat().st_mode
    lock.chmod(stat.S_IREAD)
    try:
        with pytest.raises(PermissionError), lock.open("a+b"):
            pass
        assert check(tmp_path) == 0
        assert "Verified events in the chain: 2." in capsys.readouterr().out
    finally:
        lock.chmod(mode)
