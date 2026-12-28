# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from copy import deepcopy
from hashlib import sha256
from uuid import UUID

import rfc8785

from hournull import ocsf
from hournull.audit import audit_result
from hournull.config.schema import Scope
from hournull.intake import RawRecord
from hournull.packs import convert, load_packs
from hournull.server.results import item
from hournull.server.tools import call_tool
from hournull.store.contract import QueryResult


class Reader:
    def run(self, query, scope):
        return QueryResult(
            [{"value": "private REF-abcd", "time": "now", "hz_event_id": "id"}],
            1,
            True,
            [frozenset()],
        )


def test_calls(tmp_path):
    packs = load_packs()
    arguments = {"where": [{"field": "user", "value": "\u03bb", "op": "eq"}]}
    success = call_tool(Reader(), Scope(), "search_events", arguments)
    assert "private" in success["text"]
    failure = call_tool(Reader(), Scope(), "search_events", {}, admitted=-Scope().max_seconds)
    refused = item({"code": "refused", "reason": "Check your scope."})
    for login, response in zip(("stdio", "token", "idp"), (success, refused, failure), strict=True):
        assert (
            audit_result(
                tmp_path,
                agent="analyst",
                address="192.0.2.1",
                client=None if login == "stdio" else "../\u00e9",
                login=login,
                tool="search_events",
                parameters=arguments,
                result=response,
                plants={"q": "ref-ABCD", "other": "missing"},
            )
            is response
        )
    (path,) = tmp_path.glob("*.jsonl")
    assert b"private" not in path.read_bytes()
    events = list(map(json.loads, path.read_bytes().splitlines()))
    assert len(events) == 3
    chain = (tmp_path / "chain_uid").read_text()
    assert UUID(chain).version == 4
    for i, record in enumerate(events):
        assert not ocsf.validate(record)
        result = convert(RawRecord(deepcopy(record), None, 1, None, None, None), packs)
        assert result.pack.name == "ocsf-passthrough"
        (ev,) = result.events
        assert ev.event == record and ev.passthrough
        assert ev.flagged == ("api.request.data", "actor.application.name")
        metadata = record["metadata"]
        assert metadata["profiles"] == ["ai_operation", "record_integrity"]
        assert metadata["product"]["name"] == "hournull"
        assert metadata["labels"] == [("stdio", "token", "idp")[i]]
        assert record["type_uid"] == 600302 and record["severity_id"] == 0
        uid = UUID(metadata["uid"])
        assert uid.version == 7 and uid.int >> 80 == record["time"]
        assert record["ai_agent"]["uid"] == "analyst"
        assert record["actor"]["application"]["name"] == ("../\u00e9" if i else "unknown")
        assert record["src_endpoint"]["ip"] == ("192.0.2.1" if i else "127.0.0.1")
        api = record["api"]
        assert api["operation"] == "search_events"
        assert api["request"]["uid"] == str(uid)
        assert api["request"]["data"].isascii()
        assert json.loads(api["request"]["data"]) == arguments
        assert record["status_id"] == (2 if i else 1)
        assert record.get("status_detail") == (None, "refused", "error")[i]
        sent = (success, refused, failure)[i]
        assert api["response"]["data"] == {
            "result_sha256": sha256(sent["text"].encode()).hexdigest(),
            "rows": 0 if i else 1,
            "truncated": not i,
            "bytes": len(json.dumps(sent, ensure_ascii=False, separators=(",", ":")).encode()),
            "planted": [] if i else ["q"],
        }
        unsigned = deepcopy(record)
        (entry,) = unsigned["attestation_list"]
        assert entry["chain_uid"] == chain
        if i:
            prior = events[i - 1]
            assert entry["prev_event"] == {
                "uid": prior["metadata"]["uid"],
                "type_uid": prior["type_uid"],
                "fingerprint": prior["attestation_list"][0]["fingerprint"],
            }
        else:
            assert "prev_event" not in entry
        fp = entry.pop("fingerprint")
        assert fp == {"algorithm_id": 3, "value": sha256(rfc8785.dumps(unsigned)).hexdigest()}
