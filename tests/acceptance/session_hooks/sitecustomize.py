# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Control only the server or verifier launched with this directory on its path."""

import os
import sys
from datetime import datetime, timedelta
from threading import Timer

point = os.environ["SESSION_POINT"]

if point == "login_time":
    import jwt.api_jwt

    from hournull.server import logins

    class Held(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls.fromtimestamp(float(os.environ["LOGIN_TIME"]), tz)

    logins.datetime = jwt.api_jwt.datetime = Held

if point == "disconnect_auth":
    from hournull.server.logins import Tokens

    async def disconnected(self, token):
        return None

    Tokens.verify_token = disconnected

if point == "skip_audience":
    import jwt

    decode = jwt.decode

    def without_audience(*args, **kwargs):
        kwargs["options"] = {**kwargs["options"], "verify_aud": False}
        return decode(*args, **kwargs)

    jwt.decode = without_audience

if point == "disconnect_audit":
    from hournull.server import dispatch

    dispatch.audit_result = lambda root, **kw: kw["result"]

if point == "missing_previous":
    from hournull.audit import journal

    attest = journal.attest

    def restart(record, chain, previous):
        # Keep a valid fingerprint so only the link is broken.
        attest(record, chain, None)

    journal.attest = restart

if point in ("partial", "rollover"):
    from hournull import audit
    from hournull.audit import journal

    if point == "rollover":

        class Yesterday(datetime):
            @classmethod
            def now(cls, tz=None):
                return super().now(tz) - timedelta(days=1)

        journal.datetime = audit.datetime = Yesterday

    write = journal._write
    first = True

    def interrupt(stream, data):
        global first
        if first:
            first = False
            return write(stream, data)
        write(stream, data[: len(data) // 2])
        # Terminate without unwinding the lock or the append rollback.
        os._exit(77)

    journal._write = interrupt

if point == "verifying":
    from hournull.audit import verification

    check = verification._check

    def pause(*args):
        verification._check = check
        timer = Timer(float(os.environ["SESSION_TIMEOUT"]), os._exit, args=(1,))
        timer.start()
        try:
            print("Reading the first event.", flush=True)
            assert sys.stdin.readline().strip() == "continue"
        finally:
            timer.cancel()
        return check(*args)

    verification._check = pause
