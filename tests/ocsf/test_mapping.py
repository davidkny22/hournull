# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check class lookup, the filling of missing values and the repair of invalid ones."""

import json

from hournull.ocsf import class_names, fill, get_class, salvage, validate


def test_lookup():
    cls = get_class("dns_activity")
    assert cls == get_class(4003)
    assert cls.activity_id("qUeRy") == 1
    assert cls.lookup("answers").is_array
    assert cls.lookup("answers.0.rdata").type == "string_t"
    assert not cls.lookup("src_endpoint.ip").is_array
    assert cls.lookup("src_endpoint.ip").type == "ip_t"
    assert cls.lookup("src_endpoint.ip.tail") is None
    assert cls.lookup("missing") is None
    assert "registry_key_activity" in class_names
    assert get_class("win/registry_key_activity") is None
    for name in class_names:
        assert get_class(get_class(name).uid).name == name


def complete(event, name="dns_activity", activity=None):
    fill(
        event,
        class_name=name,
        pack="example",
        ocsf_version="1.10.0",
        original_time="source",
        activity=activity,
    )
    return event


def test_fill():
    event = complete(
        {"time": 1, "src_endpoint": {"ip": "host"}, "severity_id": None}, activity="Query"
    )
    assert event == {
        "time": 1,
        "src_endpoint": {"ip": "host"},
        "severity_id": 0,
        "category_uid": 4,
        "class_uid": 4003,
        "activity_id": 1,
        "type_uid": 400301,
        "metadata": {
            "version": "1.10.0",
            "product": {"name": "example"},
            "original_time": "source",
            "profiles": [],
        },
    }
    assert not validate(event)
    event["severity_id"] = 2
    event["metadata"]["product"]["name"] = "existing"
    event["metadata"]["profiles"] = ["record_integrity"]
    before = json.loads(json.dumps(event))
    complete(event)
    assert event == before
    assert complete({})["type_uid"] == 400300
    assert complete({"activity_id": 2})["type_uid"] == 400302


def test_profiles():
    event = complete({"process": {"euid": 1, "created_time_dt": "text"}}, "process_activity")
    assert event["metadata"]["profiles"] == ["datetime", "linux/linux_users", "macos/macos_users"]
    assert complete({"device": {"type_id": 1}})["metadata"]["profiles"] == ["host"]


def test_salvage():
    event = complete(
        {
            "time": 1,
            "src_endpoint": {"port": -1, "ip": "host"},
            "rcode_id": 99999,
            "answers": [{"rdata": ["secret"]}],
            "dst_endpoint": {"ip": "a" * 46},
            "message": "failed",
            "unmapped": {"f1": {}, "f3": {}},
        }
    )
    sources = {
        "src_endpoint.port": "port",
        "src_endpoint.ip": "ip",
        "rcode_id": "code",
        "answers.0.rdata": "answer",
        "dst_endpoint.ip": "dest",
        "message": "msg",
    }
    problems = validate(event)
    assert "secret" not in repr(problems)
    assert "answers.0.rdata" in {p.path for p in problems}
    remaining = salvage(event, sources, failed={"message"})
    assert not remaining
    assert event["answers"] == []
    assert "dst_endpoint" not in event
    assert event["src_endpoint"] == {"ip": "host"}
    assert event["unmapped"] == {
        "f1": {},
        "f3": {},
        "f2": {"name": "port", "value": -1},
        "f4": {"name": "code", "value": 99999},
        "f5": {"name": "answer", "value": '["secret"]'},
        "f6": {"name": "dest", "value": "a" * 46},
        "f7": {"name": "msg", "value": "failed"},
    }
    event["severity_id"] = False
    assert "severity_id" in {p.path for p in salvage(event, {"severity_id": "level"})}
    assert "severity_id" not in event


def test_salvage_array():
    event = complete({"time": 1, "src_endpoint": {"ip": "host"}, "answers": [1, 2]})
    assert not salvage(event, {"answers": "values"})
    assert event["unmapped"] == {
        "f1": {"name": "values.0", "value": 1},
        "f2": {"name": "values.1", "value": 2},
    }
    assert event["answers"] == []


def test_nested_values():
    event = complete(
        {
            "time": 1,
            "src_endpoint": {"hostname": "host", "port": 65536, "ip": "a" * 46, "type_id": 98},
            "answers": [{"rdata": False}],
        }
    )
    errors = salvage(event, {"src_endpoint": "client", "answers": "replies"})
    assert not errors
    assert event["answers"] == []
    assert event["src_endpoint"] == {"hostname": "host"}
    assert list(event["unmapped"].values()) == [
        {"name": "client.port", "value": 65536},
        {"name": "client.ip", "value": "a" * 46},
        {"name": "client.type_id", "value": 98},
        {"name": "replies.0.rdata", "value": False},
    ]


def test_emptied_required_endpoint():
    event = complete(
        {
            "time": 1,
            "actor": {"application": {"name": "client"}},
            "api": {"operation": "List"},
            "src_endpoint": {"ip": "x" * 46},
        },
        "api_activity",
    )
    errors = salvage(event, {"src_endpoint.ip": "address"})
    assert "src_endpoint" not in event
    assert [problem.path for problem in errors] == ["src_endpoint"]
    assert event["unmapped"] == {"f1": {"name": "address", "value": "x" * 46}}
