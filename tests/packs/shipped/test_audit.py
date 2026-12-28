# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the shipped pack ocsf-passthrough."""

from copy import deepcopy
from hashlib import sha256
from uuid import uuid4

import pytest
import rfc8785

from hournull import ocsf
from hournull.intake import RawRecord
from hournull.packs import convert, load_packs
from tests.audit.support import records, send


def test_written_operation(tmp_path):
    send(tmp_path)
    (raw,) = records(tmp_path)
    (event,) = convert(RawRecord(raw, None, 1, None, None, None), load_packs()).events
    assert event.observables["action"] == raw["api"]["operation"] == "search_events"


@pytest.mark.parametrize(
    ("login", "status", "detail"),
    [
        ("stdio", 1, None),
        ("token", 2, "refused"),
        ("idp", 2, "error"),
        ("token", 1, None),
        ("idp", 1, None),
    ],
)
def test_audit(login, status, detail):
    stamp = 1735689600000
    uid = f"{stamp:012x}"
    uid = f"{uid[:8]}-{uid[8:]}-7000-8000-000000000001"
    attestation = {"chain_uid": str(uuid4())}
    result = {"rows": 0, "bytes": 2, "truncated": False, "result_sha256": sha256(b"[]").hexdigest()}
    event = {
        "time": stamp,
        "class_uid": 6003,
        "category_uid": 6,
        "activity_id": 2,
        "type_uid": 600302,
        "metadata": {
            "uid": uid,
            "version": "1.10.0",
            "product": {"name": "hournull"},
            "profiles": ["ai_operation", "record_integrity"],
            "labels": [login],
        },
        "severity_id": 0,
        "status_id": status,
        "ai_agent": {"uid": "analyst"},
        "actor": {"application": {"name": "client"}},
        "src_endpoint": {"ip": "127.0.0.1"},
        "api": {
            "operation": "search",
            "request": {"uid": uid, "data": '{"user":"visitor"}'},
            "response": {"data": result},
        },
        "attestation_list": [attestation],
    }
    if detail:
        event["status_detail"] = detail
    attestation["fingerprint"] = {
        "algorithm_id": 3,
        "value": sha256(rfc8785.dumps(event)).hexdigest(),
    }
    expected = deepcopy(event)
    assert not ocsf.validate(expected)
    result = convert(RawRecord(event, None, 1, None, None, None), load_packs())
    assert result.pack.name == "ocsf-passthrough"
    (ev,) = result.events
    assert ev.observables["action"] == expected["api"]["operation"]
    assert ev.passthrough
    assert ev.event == expected
    assert ev.flagged == ("api.request.data", "actor.application.name")
    assert ev.instant.isoformat() == "2025-01-01T00:00:00+00:00"
