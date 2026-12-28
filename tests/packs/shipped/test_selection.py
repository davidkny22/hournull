# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check all selectors, including those hidden by an earlier match."""

import json
from pathlib import Path

from hournull.intake import RawRecord
from hournull.packs import load_packs
from hournull.packs.routing import matches


def test_exclusive_sources():
    packs = load_packs()
    owners = {}
    for pack in packs:
        for kind in pack.sourcetypes:
            assert kind not in owners
            owners[kind] = pack.name

    def check(payload, kind, expected):
        record = RawRecord(payload, kind, 1, None, None, None)
        assert [p.name for p in packs if matches(p, record)] == [expected]

    folder = Path(__file__).parent
    for path in folder.glob("hosts/*.json"):
        case = json.loads(path.read_bytes())
        name = case["expected"]["metadata"]["product"]["name"]
        check(case["raw"], case["sourcetype"], name)
        if name == "sysmon":
            check(case["raw"], None, name)
    for path in folder.glob("*.json"):
        for case in json.loads(path.read_bytes()):
            row = case["result"]
            payload = row["_raw"]
            if payload.startswith("{"):
                payload = json.loads(payload)
            check(payload, row["sourcetype"], path.stem)
            check(payload, None, path.stem)
    check("<Event><System><Channel>Security</Channel></System></Event>", None, "windows-events")
    check({"rule": {"id": "12"}, "agent": {"name": "work"}}, None, "wazuh-alerts")
    check({"attestation_list": [{"chain_uid": "chain"}]}, None, "ocsf-passthrough")
