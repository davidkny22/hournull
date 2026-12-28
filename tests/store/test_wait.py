# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

from contextlib import ExitStack
from types import SimpleNamespace

from hournull.store import locks


def test_wait_message(tmp_path, monkeypatch, capsys):
    path = tmp_path / "audit.lock"
    clock = 0
    notices = []

    def sleep(delay):
        nonlocal clock, already_notified
        clock += delay
        notices.extend(capsys.readouterr().err.splitlines())
        # Give the waiter another poll to catch a repeated notice.
        if already_notified:
            held.close()
        already_notified = bool(notices)
        if clock > 60:
            raise TimeoutError("The waiter did not report the lock.")

    already_notified = False
    monkeypatch.setattr(locks, "time", SimpleNamespace(monotonic=lambda: clock, sleep=sleep))
    with ExitStack() as held:
        held.enter_context(locks.exclusive(path))
        with locks.exclusive(path, wait=True):
            pass
    notices.extend(capsys.readouterr().err.splitlines())
    assert len(notices) == 1 and path.name in notices[0]
    with locks.exclusive(path, wait=True):
        pass
    assert not capsys.readouterr().err
