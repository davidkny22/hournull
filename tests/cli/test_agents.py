# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import os
import stat
import tomllib

import pytest

from hournull.cli import main


@pytest.mark.parametrize("prefix", [b"", b"agents = [] # keep this\r\n"])
def test_add(tmp_path, capsys, prefix):
    path = tmp_path / "config.toml"
    before = prefix + b'# hello\r\n[scopes.reader] # logs\r\nclasses = ["*"]\r\n'
    path.write_bytes(before)
    args = ["--config", str(path), "agents", "add", 'a"b', "--scope", "reader"]
    assert main(args) == 0
    output = capsys.readouterr()
    (token,) = output.out.splitlines()
    assert "only once" in output.err and "Restart" in output.err
    assert token not in output.err
    assert len(base64.urlsafe_b64decode(token + "=")) == 32
    after = path.read_bytes()
    assert before[len(prefix) :] in after and token.encode() not in after
    assert not prefix or b"# keep this" in after
    assert tomllib.loads(after.decode())["agents"] == [
        {"id": 'a"b', "scope": "reader", "token_sha256": hashlib.sha256(token.encode()).hexdigest()}
    ]
    assert main(args) == 2
    error = capsys.readouterr()
    assert not error.out and 'a"b' in error.err and "already exists" in error.err
    assert path.read_bytes() == after


@pytest.mark.skipif(os.name != "posix", reason="POSIX group mode bits require POSIX.")
def test_preserve_group_read(tmp_path):
    path = tmp_path / "hournull.toml"
    path.write_text("[scopes.reader]\n")
    path.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
    previous = stat.S_IMODE(path.stat().st_mode)
    assert main(["--config", str(path), "agents", "add", "bot", "--scope", "reader"]) == 0
    assert stat.S_IMODE(path.stat().st_mode) == previous
