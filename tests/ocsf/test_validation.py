# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare the validator with recorded results of the OCSF validator."""

import json
from pathlib import Path

import pytest

from hournull.ocsf import validate

CASES = {
    name: case
    for filename in ("validator-cases.json", "validator-cases-2.json", "disagreements.json")
    for name, case in json.loads(Path(__file__).with_name(filename).read_bytes()).items()
}

# OCSF counts these nulls toward a constraint. hournull treats them as absent.
NULL_CONSTRAINTS = {"constraint_null": "actor.user", "case_19": "databucket.file.owner"}


@pytest.mark.parametrize("name", CASES)
def test_agrees_with_ocsf_validator_except_for_null_constraints(name):
    case = CASES[name]
    problems = validate(case["event"])
    if name in NULL_CONSTRAINTS:
        assert [problem.path for problem in problems] == [NULL_CONSTRAINTS[name]]
        return
    assert (not problems) == (case["official"]["error_count"] == 0), problems


@pytest.mark.parametrize(
    ("uid", "category", "fields", "required"),
    [
        (205019, 5, {"name": "app", "query_result_id": 1}, "name"),
        (3002, 3, {"user": {"name": "user"}, "service": {"name": "service"}}, "user"),
        (4001, 4, {"dst_endpoint": {"port": 65535, "ip": "192.0.2.1"}}, "dst_endpoint"),
        (
            5022,
            5,
            {
                "query_result_id": 1,
                "startup_item": {"name": "app", "start_type_id": 0, "process": {"pid": 1}},
            },
            "startup_item",
        ),
    ],
)
def test_required_attributes_and_constraints(uid, category, fields, required):
    event = {
        "time": 1,
        "class_uid": uid,
        "category_uid": category,
        "activity_id": 1,
        "type_uid": uid * 100 + 1,
        "severity_id": 0,
        "metadata": {"version": "1.10.0", "product": {"name": "test"}},
        **fields,
    }
    assert not validate(event)
    if uid == 4001:
        del event["dst_endpoint"]["ip"]
        assert validate(event)
    if uid == 5022:
        item = event["startup_item"]
        item["job"] = {"name": "other"}
        assert validate(event)
        del item["job"], item["process"]
        assert validate(event)
    del event[required]
    assert validate(event)
