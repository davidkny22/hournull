# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Keep the request as sent when the client's serializer would change it."""

import json
from hashlib import sha256

import httpx2

from hournull import ocsf
from hournull.audit import verify

from .connections import command, configure, records, serving


def test_nonfinite_requests(setup):
    path, _ = setup
    url = configure(path)
    added = command(path, "agents", "add", "bot", "--scope", "reader")
    assert added.returncode == 0
    arguments = [
        '{"limit":NaN}',
        '{"limit":1e999}',
        '{"where":[{"field":"class_uid","op":"in","value":[-Infinity]}]}',
    ]
    headers = {
        "Authorization": "Bearer " + added.stdout.strip(),
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    expected_requests = [
        '{"limit":"NaN"}',
        '{"limit":"Infinity"}',
        '{"where":[{"field":"class_uid","op":"in","value":["-Infinity"]}]}',
    ]
    replies = []
    with serving(path, url), httpx2.Client(headers=headers, trust_env=False, timeout=20) as client:
        for i, args in enumerate(arguments):
            request = (
                '{"jsonrpc":"2.0","id":' + str(i) + ',"method":"tools/call",'
                '"params":{"name":"search_events","arguments":' + args + "}}"
            )
            response = client.post(url, content=request.encode())
            assert response.status_code == 200
            result = response.json()["result"]
            assert result["isError"]
            (item,) = result["content"]
            body = json.loads(item["text"])
            assert body["code"] == "error" and "audit" not in body["reason"]
            replies.append(item)
    log = records(path)
    assert len(log) == verify(path.parent / "hournull-audit").count == len(arguments)
    for entry, expected, item in zip(log, expected_requests, replies, strict=True):
        assert entry["api"]["request"]["data"] == expected
        assert entry["status_detail"] == "error" and not ocsf.validate(entry)
        assert entry["api"]["response"]["data"] == {
            "result_sha256": sha256(item["text"].encode()).hexdigest(),
            "bytes": len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode()),
            "rows": 0,
            "truncated": False,
        }
