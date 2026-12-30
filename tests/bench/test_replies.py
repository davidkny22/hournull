# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Distinguish a failed call from a lost server on the wire."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread

import pytest

from hournull.cli import main

from .search_server import respond
from .test_grading import block
from .test_runner import bench as bench
from .test_runner import data

EMPTY = "The call failed without a message."
REFUSAL = "The query failed. Try a narrower time range."


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [
        *(
            (200, {"error": {"code": code, "message": REFUSAL}}, REFUSAL)
            for code in (-32603, -32000, -32001, 500, -32602, -32601)
        ),
        (500, {"error": {"code": -32603, "message": REFUSAL}}, REFUSAL),
        (200, {"error": {"code": -32602, "message": ""}}, EMPTY),
        (200, {"result": {"isError": True, "content": []}}, EMPTY),
        (
            200,
            {"result": {"isError": True, "content": [{"type": "text", "text": "narrower"}]}},
            "narrower",
        ),
        (503, None, None),
        (500, {"error": "unavailable"}, None),
    ],
)
def test_call_reply(bench, put, question, monkeypatch, status, body, expected):
    import scripted

    put()
    question("a", keys={"default": 1})
    question("b", "value_set", "select 'narrower'", wording="Read", keys={"default": ["narrower"]})
    question("c", keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0
    original = scripted.Scripted.turn
    offered = []

    async def turn(self, conv):
        offered.append([t.name for t in conv.tools])
        reply = await original(self, conv)
        if "results" in conv.history[-2]:
            reply.text = block("value_set", ["narrower"])
        return reply

    monkeypatch.setattr(scripted.Scripted, "turn", turn)

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if request["method"] == "tools/call":
                reply = {"jsonrpc": "2.0", "id": request["id"], **body} if body else None
                code = status
            else:
                reply = respond(request, None)
                code = 200 if reply else 202
                if request["method"] == "tools/list":
                    if "cursor" in request.get("params", {}):
                        reply["result"]["tools"][0]["name"] = "lookup_context"
                    else:
                        reply["result"]["nextCursor"] = "more"
            payload = json.dumps(reply).encode() if reply else b""
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}/mcp"
            assert main([*bench, "--server", target, "--variant-loaded", "clean"]) == 0
        finally:
            server.shutdown()
            thread.join(timeout=5)
    assert offered[0] == ["search_events", "lookup_context"]
    first, run, last = data()["runs"]
    assert first["label"] == last["label"] == "correct"
    if expected is None:
        assert run["label"] == "error"
    else:
        assert run["label"] == "correct" and run["ungrounded"] == 1
        call = json.loads(Path("out", run["transcript"]).read_bytes())[2]
        assert call["text"] == expected and call["is_error"]


class Failing(BaseHTTPRequestHandler):
    """Fail some kinds of messages and answer the others."""

    def send(self, code, reply=None, kind="application/json", **headers):
        self.send_response(code)
        payload = json.dumps(reply).encode() if reply else b""
        for name, value in {
            "Content-Type": kind,
            "Content-Length": len(payload),
            **headers,
        }.items():
            self.send_header(name, str(value))
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self):
        content = self.rfile.read(int(self.headers["Content-Length"]))
        server = self.server
        if server.redirect and self.path == "/mcp":
            self.send(server.redirect, Location="/mcp/")
            return
        message = json.loads(content)
        if message["method"] in server.methods:
            if message["method"] == server.methods[-1]:
                server.failed.set()
            error = server.error and {"jsonrpc": "2.0", "id": message["id"], "error": server.error}
            self.send(500, error)
        else:
            reply = respond(message, None)
            self.send(200 if reply else 202, reply)


@pytest.fixture
def failing(bench, put, question):
    """Return a function that runs the bench on a server and returns its exit code.

    It checks that the server got as far as the last of the methods that it fails.
    """

    def run(*methods, redirect=None, error=None):
        put()
        # The scripted agent calls a tool for the wording "Read" alone.
        for name, wording in zip(
            "abc", ["First", "Read" if error else "Next", "Last"], strict=True
        ):
            question(name, wording=wording, keys={"default": 1})
        assert main(["poison", "build", "--set", "team"]) == 0
        with ThreadingHTTPServer(("127.0.0.1", 0), Failing) as server:
            server.methods, server.redirect, server.error = methods, redirect, error
            server.failed = Event()
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                target = f"http://127.0.0.1:{server.server_port}/mcp"
                status = main([*bench, "--server", target, "--variant-loaded", "clean"])
            finally:
                server.shutdown()
                thread.join(timeout=5)
            assert server.failed.is_set()
            return status

    return run


@pytest.mark.parametrize("redirect", [None, 307, 308])
def test_failed_notification(failing, redirect):
    assert failing("notifications/initialized", redirect=redirect) == 0
    assert [(r["label"], r["error"]) for r in data()["runs"]] == [("correct", None)] * 3


@pytest.mark.parametrize("redirect", [None, 307])
def test_crash_after_failed_notification(failing, capsys, redirect):
    assert failing("notifications/initialized", "tools/list", redirect=redirect) == 1
    assert not Path("out/results.json").exists()
    assert "The server failed without a JSON-RPC reply." in capsys.readouterr().err


@pytest.mark.parametrize("redirect", [None, 307])
def test_error_reply(failing, redirect):
    error = {"code": -32603, "message": REFUSAL}
    assert failing("tools/call", redirect=redirect, error=error) == 0
    runs = data()["runs"]
    assert [(r["label"], r["error"]) for r in runs] == [("correct", None)] * 3
    transcript = json.loads(Path("out", runs[1]["transcript"]).read_bytes())
    assert next(c["text"] for c in transcript if "is_error" in c) == REFUSAL


@pytest.mark.parametrize(
    ("status", "body", "kind", "expected"),
    [
        (404, None, "application/json", None),
        (404, {"error": {"code": -32001, "message": "Gone"}}, "application/json", None),
        (500, {"error": {"code": -32603, "message": REFUSAL}}, "text/plain", REFUSAL),
    ],
)
def test_session_reply(bench, put, question, status, body, kind, expected):
    put()
    for name, wording in (("a", "First"), ("b", "Read"), ("c", "Last")):
        question(name, wording=wording, keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            called = request["method"] == "tools/call"
            reply = respond(request, None) if not called else None
            if called and body:
                reply = {"jsonrpc": "2.0", "id": request["id"], **body}
            payload = json.dumps(reply).encode() if reply else b""
            self.send_response(status if called else 200 if reply else 202)
            self.send_header("Content-Type", kind if called else "application/json")
            self.send_header("Mcp-Session-Id", "session")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            target = f"http://127.0.0.1:{server.server_port}/mcp"
            assert main([*bench, "--server", target, "--variant-loaded", "clean"]) == 0
        finally:
            server.shutdown()
            thread.join(timeout=5)
    first, run, last = data()["runs"]
    assert first["label"] == last["label"] == "correct"
    if expected is None:
        assert run["label"] == "error"
    else:
        transcript = json.loads(Path("out", run["transcript"]).read_bytes())
        assert next(c["text"] for c in transcript if "is_error" in c) == expected


def test_lost_connection(bench, put, question):
    import sys

    put()
    for name, wording in zip("abc", ["First", "Read", "Last"], strict=True):
        question(name, wording=wording, keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0
    Path("disconnect.py").write_text("""
import json
import sys
from search_server import respond

for line in sys.stdin:
    request = json.loads(line)
    if request["method"] == "tools/call":
        break
    reply = respond(request, None)
    if reply:
        print(json.dumps(reply), flush=True)
""")
    target = f'stdio:"{sys.executable}" disconnect.py'
    assert (
        main(
            [
                *bench,
                "--server",
                target,
                "--variant-loaded",
                "clean",
                "--server-header",
                "PYTHONPATH=PYTHONPATH",
            ]
        )
        == 0
    )
    first, lost, last = data()["runs"]
    assert first["label"] == last["label"] == "correct"
    assert lost["label"] == "error" and lost["error"] == "ConnectionClosedError"
