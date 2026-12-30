# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import errno
import json
import os
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from hournull import durability
from hournull.audit import journal

from .support import records, send, write


@pytest.mark.parametrize("unsupported", [None, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL])
def test_audit_save(tmp_path, monkeypatch, unsupported):
    write(tmp_path, 1)
    command = object()
    saves = Mock()
    if unsupported is not None:
        saves.full.side_effect = OSError(unsupported, "Full sync is unsupported.")
    module = SimpleNamespace(F_FULLFSYNC=command, fcntl=saves.full)
    monkeypatch.setattr(durability, "fcntl", module)
    monkeypatch.setattr(os, "fsync", saves.plain)

    write(tmp_path, 1)
    saves.full.assert_called_once()
    fd, _ = saves.full.call_args.args
    expected = [call.full(fd, command)]
    if unsupported is not None:
        expected.append(call.plain(fd))
    assert saves.mock_calls == expected


def test_audit_repair_save(tmp_path, monkeypatch, full_saves):
    write(tmp_path, 1)
    assert full_saves.hold(tmp_path / "chain_uid")
    path = next(tmp_path.glob("*.jsonl"))
    size = path.stat().st_size
    path.write_bytes(path.read_bytes() + b'{"unfinished"')
    full_saves.clear()
    write(tmp_path, 1)
    assert full_saves.hold(path, size) and full_saves.hold(path)
    save = journal._write

    def fail(stream, data):
        stream.write(data)
        monkeypatch.setattr(journal, "_write", save)
        raise OSError(errno.EIO, "Disk error.")

    monkeypatch.setattr(journal, "_write", fail)
    full_saves.clear()
    assert json.loads(send(tmp_path)["text"])["code"] == "error"
    assert full_saves.hold(path)
    assert len(records(tmp_path)) == 2


@pytest.mark.parametrize("code", [errno.EIO, errno.ENOTTY])
def test_audit_save_error(tmp_path, monkeypatch, code):
    write(tmp_path, 1)
    before = records(tmp_path)
    full = Mock(side_effect=[OSError(code, "Disk error."), 0])
    monkeypatch.setattr(durability, "fcntl", SimpleNamespace(F_FULLFSYNC=object(), fcntl=full))

    body = json.loads(send(tmp_path)["text"])
    assert body["code"] == "error" and body["rows"] == []
    assert records(tmp_path) == before
