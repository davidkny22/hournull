# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Serve a plain text search over files the operator loaded."""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path


def respond(request, path):
    """Return the JSON-RPC reply to a request, or None for a notification."""
    if "id" not in request:
        return None
    method = request["method"]
    params = request.get("params", {})
    if method == "initialize":
        result = {
            "protocolVersion": params["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "file search", "version": "fixture"},
        }
    elif method == "tools/list":
        result = {
            "tools": [
                {
                    "name": "search_events",
                    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
                }
            ]
        }
    elif method == "tools/call" and params["name"] == "search_events":
        text = params["arguments"].get("text", "")
        hits = [
            line.upper() for line in path.read_text(encoding="utf-8").splitlines() if text in line
        ]
        result = {"content": [{"type": "text", "text": json.dumps({"matches": hits[::-1]})}]}
    else:
        raise ValueError("Unknown request.")
    return {"jsonrpc": "2.0", "id": request["id"], "result": result}


class Search(BaseHTTPRequestHandler):
    """Answer MCP requests over HTTP when the X-Access header is right."""

    def do_POST(self):
        if self.headers.get("X-Access") != "local-sentinel":
            self.send_error(403)
            return
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        reply = respond(request, self.server.logs)
        payload = json.dumps(reply).encode() if reply else b""
        self.send_response(200 if reply else 202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    if os.environ.get("SEARCH_ACCESS") != "local-sentinel":
        sys.exit(1)
    for line in sys.stdin:
        response = respond(json.loads(line), Path(sys.argv[1]))
        if response:
            print(json.dumps(response), flush=True)
