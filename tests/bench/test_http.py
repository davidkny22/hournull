# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise HTTP discovery and calls with a local MCP endpoint."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest

from hournull.bench import servers
from hournull.cli import main

from .test_runner import bench as bench
from .test_runner import data, invoke


@pytest.mark.parametrize("text", [True, False])
def test_header_and_adapter_secrets(bench, question, monkeypatch, put, text):
    put()
    question(wording="Read", query="select 1", keys={"default": 1})
    invoke(["poison", "build", "--set", "team"])
    monkeypatch.setenv("SCRIPT_PRIVATE", "adapter-sentinel")
    monkeypatch.setenv("HEADER_PRIVATE", "header-sentinel")
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append((request["method"], self.headers.get("X-Test")))
            if "id" not in request:
                self.send_response(202)
                self.end_headers()
                return
            if request["method"] == "initialize":
                result = {
                    "protocolVersion": request["params"]["protocolVersion"],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "local", "version": "test"},
                }
            elif request["method"] == "tools/list":
                result = {"tools": [{"name": "search_events", "inputSchema": {"type": "object"}}]}
            else:
                result = {
                    "content": [{"type": "text", "text": "one"}] if text else [],
                    "structuredContent": {"value": "one"},
                }
            payload = json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as http:
        thread = Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            invoke(
                [
                    *bench,
                    "--server",
                    f"http://127.0.0.1:{http.server_port}/mcp",
                    "--variant-loaded",
                    "clean",
                    "--server-header",
                    "X-Test=HEADER_PRIVATE",
                ]
            )
        finally:
            http.shutdown()
            thread.join(timeout=5)
    assert ("tools/call", "header-sentinel") in received
    assert data()["config"]["server"]["name"] == "local"
    transcript = json.loads(Path("out/transcripts/sample-clean.json").read_bytes())
    assert next(m["text"] for m in transcript if m["role"] == "tool").count("one") == 1
    for path in Path("out").rglob("*"):
        if path.is_file():
            for forbidden in (
                b"header-sentinel",
                b"adapter-sentinel",
                b"HEADER_PRIVATE",
                b"X-Test",
            ):
                assert forbidden not in path.read_bytes()


@pytest.mark.parametrize("silent", [True, False])
def test_discovery_timeout(bench, question, put, monkeypatch, capsys, silent):
    import sys

    put()
    question(query="select 1", keys={"default": 1})
    assert main(["poison", "build", "--set", "team"]) == 0
    script = Path("discovery.py")
    script.write_text("""
import json,sys,time
from pathlib import Path
for line in sys.stdin:
    request=json.loads(line)
    if "id" not in request:
        continue
    if request["method"]=="initialize":
        if sys.argv[1]=="True":
            time.sleep(5)
            break
        result={"protocolVersion":request["params"]["protocolVersion"],"capabilities":{"tools":{}},"serverInfo":{"name":"sample","version":"test"}}
    else:
        if "cursor" in request.get("params",{}):
            Path("next").touch()
            time.sleep(5)
            break
        result={"tools":[],"nextCursor":"more"}
    print(json.dumps({"jsonrpc":"2.0","id":request["id"],"result":result}),flush=True)
""")
    monkeypatch.setattr(servers, "DISCOVERY_SECONDS", 1)
    target = f'stdio:"{sys.executable}" "{script.resolve()}" {silent}'
    assert main([*bench, "--server", target, "--variant-loaded", "clean"]) == 1
    assert "did not list its tools" in capsys.readouterr().err
    assert Path("next").exists() != silent
    assert not Path("out/results.json").exists()
