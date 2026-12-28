# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Populate a loopback fixture, or a dedicated Docker test index with a date mapping."""

import os
import re
import ssl
from contextlib import contextmanager
from threading import Thread
from urllib.parse import urlsplit
from uuid import uuid4

import httpx2

from tests.intake.opensearch.server import Server

from .paths import TIMEOUT

PREFIX = "HOURNULL_TEST_OS_"
WRITER = ("WRITE_USER", "WRITE_PASSWORD")


@contextmanager
def cluster(real, env):
    """Yield the address, CA file, index and client of a search server.

    Start a stand-in server unless real is true. A real server needs the HOURNULL_TEST_OS_
    variables.
    """
    if not real:
        with Server() as server:
            thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            env["HOURNULL_OS_USER"] = "reader"
            env["HOURNULL_OS_PASSWORD"] = "private-test-login"  # noqa: S105
            try:
                yield server.url, "ca.pem", "logs-*", server
                allowed = {
                    ("POST", "/logs-*/_search/point_in_time"),
                    ("POST", "/_search"),
                    ("DELETE", "/_search/point_in_time"),
                }
                assert set(server.calls) == allowed
            finally:
                server.shutdown()
                thread.join(timeout=TIMEOUT)
        return

    url, ca, index = (os.environ[PREFIX + key] for key in ("URL", "CA", "INDEX"))
    assert urlsplit(url).hostname in ("localhost", "127.0.0.1", "::1")
    assert re.fullmatch("[a-z0-9][a-z0-9_.-]*", index), "Use a dedicated concrete test index."
    for key in ("USER", "PASSWORD"):
        env["HOURNULL_OS_" + key] = os.environ[PREFIX + key]
    login = tuple(os.environ[PREFIX + key] for key in WRITER)
    assert login[0] != env["HOURNULL_OS_USER"]
    with httpx2.Client(
        base_url=url,
        auth=login,
        verify=ssl.create_default_context(cafile=ca or None),
        trust_env=False,
        timeout=TIMEOUT,
    ) as client:
        yield url, ca, index, client


@contextmanager
def documents(target, index):
    """Yield an ID prefix and the functions that add and remove a document.

    Remove every document that is left at the end.
    """
    owned = {}
    prefix = uuid4().hex

    def put(uid, body):
        if isinstance(target, Server):
            target.docs.append((body.get("@timestamp"), "logs-a", uid, body))
        else:
            path = f"{index}/_create/{uid}?refresh=true"
            result = target.put(path, json=body)
            assert result.status_code == 201, result.status_code
        owned[uid] = body

    def remove(uid):
        assert uid in owned
        if isinstance(target, Server):
            target.docs[:] = [row for row in target.docs if row[2] != uid]
        else:
            result = target.delete(f"{index}/_doc/{uid}?refresh=true")
            assert result.status_code == 200, result.status_code
        del owned[uid]

    try:
        yield prefix, put, remove
    finally:
        for uid in list(owned):
            remove(uid)
