# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check polling and credential boundaries through the command."""

import socket
from datetime import timedelta
from threading import Thread

import pytest

from hournull.cli import main
from hournull.config import load_config
from hournull.intake import journal, watch
from hournull.intake.opensearch.client import connect

from .conftest import configure
from .server import Server
from .test_import import CMD, doc, messages, run


def test_outage(cluster, monkeypatch, capsys):
    c = cluster
    events = []

    def tick(seconds):
        events.append(capsys.readouterr())
        if len(events) == 1:
            c.now += timedelta(minutes=1)
        if len(events) == 2:
            c.fault = "offline"
        if len(events) == 4:
            c.fault = ""
        if len(events) == 5:
            c.docs.append(doc(c, "late"))
        if len(events) >= 7:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", tick)
    assert main([*CMD, "--follow", "--since", c.start.isoformat()]) == 0
    assert len(events) == 7
    assert "Records read 0" in events[0].out
    assert events[1] == events[6] == ("", "")
    for i in (2, 3):
        assert "did not answer" in events[i].err
    assert "responding again" in events[4].out
    assert "Records read 1" in events[5].out
    assert messages() == ["late"]


def test_recover_publication(cluster, monkeypatch):
    c = cluster
    original = journal.finish
    failed = False
    ticks = 0

    def interrupt(root, backend, record):
        nonlocal failed
        if not failed and record.get("identifiers"):
            failed = True
            raise OSError
        original(root, backend, record)

    def tick(seconds):
        nonlocal ticks
        ticks += 1
        if ticks == 1:
            c.docs.append(doc(c, "late"))
        if ticks >= 3:
            raise KeyboardInterrupt

    monkeypatch.setattr(journal, "finish", interrupt)
    monkeypatch.setattr(watch.time, "sleep", tick)
    assert main([*CMD, "--follow", "--since", c.start.isoformat()]) == 0
    assert failed and messages() == ["late"]


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("offline", "did not answer"),
        ("partial", "partial"),
        ("missing-index", "configured index"),
        ("login", "refused the login"),
        ("certificate", "certificate is not trusted"),
    ],
)
def test_reason(cluster, monkeypatch, capsys, fault, reason):
    c = cluster
    c.fault = fault
    if fault == "login":
        monkeypatch.setenv("HOURNULL_OS_PASSWORD", "incorrect")
    if fault == "certificate":
        configure(c.url, "")

    def no_retry(_):
        pytest.fail("A first poll failure must stop the command.")

    monkeypatch.setattr(watch.time, "sleep", no_retry)
    assert main([*CMD, "--follow"]) == 1
    error = capsys.readouterr().err
    assert "siem" in error and reason in error and "private-" not in error


@pytest.mark.parametrize("anonymous", [True, False])
def test_http(cluster, monkeypatch, anonymous):
    with Server(secure=False) as server:
        server.anonymous = anonymous
        if anonymous:
            monkeypatch.delenv("HOURNULL_OS_USER")
            monkeypatch.setenv("HOURNULL_OS_PASSWORD", "")
        configure(server.url, "")
        server.docs = [doc(cluster, "alert")]
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            assert run(cluster) == 0
            assert messages() == ["alert"]
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_login_ignores_proxy(cluster, monkeypatch):
    with Server(secure=False) as proxy, Server(secure=False) as server:
        for key in ("no_proxy", "NO_PROXY", "http_proxy", "REQUEST_METHOD"):
            monkeypatch.delenv(key, raising=False)
        monkeypatch.setenv("HTTP_PROXY", proxy.url)
        configure(server.url, "")
        server.docs = [doc(cluster, "direct")]
        threads = [
            Thread(target=s.serve_forever, args=(0.02,), daemon=True) for s in (proxy, server)
        ]
        for thread in threads:
            thread.start()
        try:
            status = run(cluster)
            assert not proxy.calls
            assert status == 0 and messages() == ["direct"]
        finally:
            proxy.shutdown()
            server.shutdown()
            for thread in threads:
                thread.join(timeout=5)


def test_localhost_login(cluster, monkeypatch):
    resolve = socket.getaddrinfo

    def numeric_only(host, *args, **kwargs):
        if host in ("localhost", b"localhost"):
            pytest.fail("The resolver received the login destination by name.")
        return resolve(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", numeric_only)
    with Server(secure=False) as server:
        configure(server.url.replace("127.0.0.1", "localhost"), "")
        server.docs = [doc(cluster, "local")]
        thread = Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            assert run(cluster) == 0
            assert messages() == ["local"]
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_url_login(cluster, capsys):
    configure(cluster.url.replace("://", "://user:pass@"), "ca.pem")
    assert run(cluster) == 1
    error = capsys.readouterr().err
    assert "without credentials" in error and "user:pass" not in error
    assert not cluster.calls


@pytest.mark.parametrize("missing", ["HOURNULL_OS_USER", "HOURNULL_OS_PASSWORD"])
def test_half_login(cluster, monkeypatch, missing, capsys):
    monkeypatch.setenv(missing, "")
    assert run(cluster) == 1
    assert missing in capsys.readouterr().err
    assert cluster.calls == []


def test_remote_http(cluster, monkeypatch, capsys):
    configure("http://search.invalid:9200", "")

    def forbidden(*args, **kwargs):
        pytest.fail("The client tried to send credentials over HTTP.")

    monkeypatch.setattr("httpx2.Client.request", forbidden)
    assert run(cluster) == 1
    assert "loopback" in capsys.readouterr().err
    monkeypatch.delenv("HOURNULL_OS_USER")
    monkeypatch.delenv("HOURNULL_OS_PASSWORD")
    with connect(load_config().sources["siem"]) as client:
        assert client.auth is None


@pytest.mark.parametrize("mapping", ["date_time", "date_nanos"])
def test_mapping(cluster, mapping):
    c = cluster
    c.mapping = mapping
    fraction = "999999999" if mapping == "date_nanos" else "999"
    stamp = c.start.strftime("%Y-%m-%dT%H:%M:59.") + fraction + "Z"
    c.docs = [(stamp, "logs-a", "id", {"at": stamp, "@timestamp": stamp, "msg": stamp})]
    assert run(c) == 0
    assert messages() == [stamp]


def test_close_after_deletion(cluster, monkeypatch, capsys):
    c = cluster
    c.docs = [doc(c, "first")]
    events = []

    def tick(seconds):
        events.append(capsys.readouterr())
        if len(events) == 1:
            c.docs.clear()
            c.now += timedelta(days=1)
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr(watch.time, "sleep", tick)
    assert main([*CMD, "--follow", "--since", c.start.isoformat()]) == 0
    assert "no longer held at the last check: 1." in events[1].out
    assert "Records read 0" not in events[1].out
    assert messages() == ["first"]
