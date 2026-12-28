# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare the shipped packs with the complete expected events of sample records."""

import json
from pathlib import Path

import pytest

from hournull import ocsf
from hournull.intake import ExportInfo, RawRecord
from hournull.packs import convert, load_packs, milliseconds
from hournull.packs.loading import COLUMNS
from tests.reference import VERSION


@pytest.fixture(scope="module")
def packs():
    return load_packs()


def mapped(packs, raw, kind=None, export=None):
    result = convert(RawRecord(raw, kind, 1, None, None, export), packs)
    assert result.status == "converted"
    (ev,) = result.events
    assert ev.rejection is None
    if not ev.passthrough:
        ev.event["time"] = milliseconds(ev.instant)
        ocsf.fill(
            ev.event,
            class_name=ev.class_name,
            pack=result.pack.name,
            ocsf_version=result.pack.ocsf_version,
            original_time=ev.original_time,
            activity=ev.activity,
        )
        assert not ocsf.salvage(ev.event, ev.sources, failed=ev.failed)
    assert not ocsf.validate(ev.event)
    return ev


@pytest.mark.parametrize(
    "file", sorted(Path(__file__).parent.glob("hosts/*.json")), ids=lambda p: p.stem
)
def test_real_event(packs, file):
    case = json.loads(file.read_bytes())
    export = ExportInfo(**case["export"]) if case["export"] else None
    ev = mapped(packs, case["raw"], case["sourcetype"], export)
    assert ev.event == case["expected"]
    assert ev.observables == {**dict.fromkeys(COLUMNS), **case["columns"]}
    assert ev.observed == case["observed"]
    assert ev.flagged[-1] == "unmapped"
    if file.name.startswith("aws-cloudtrail-") and "http_request.user_agent" in case["flags"]:
        assert ev.flagged[0] == "http_request.user_agent"


@pytest.mark.parametrize("host", ["192.0.2.17", "2001:db8::7", "::ffff:192.0.2.17"])
@pytest.mark.parametrize("source", ["windows-registry", "wazuh-alerts", "sysmon"])
def test_address_host(packs, host, source):
    if source == "wazuh-alerts":
        ev = mapped(
            packs,
            {"timestamp": "2025-01-01T00:00:00Z", "agent": {"name": host}, "rule": {"id": "42"}},
        )
    else:
        folder = Path(__file__).parent / "hosts"
        case = json.loads(next(folder.glob(f"{source}-*.json")).read_bytes())
        export = ExportInfo(**case["export"])
        export.host = host
        raw = case["raw"].replace(case["expected"]["device"]["name"], host)
        ev = mapped(packs, raw, case["sourcetype"], export)
    assert ev.event["device"]["name"] == host
    assert ev.event["device"]["hostname"] == host
    assert ev.observables["host"] == host


@pytest.mark.parametrize("indexed", [False, True])
@pytest.mark.parametrize(
    "data",
    [
        {"srcip": "192.0.2.1", "srcuser": "lab\\visitor", "url": "/path"},
        {"dstip": "192.0.2.2", "dstuser": "visitor"},
        {"srcuser": "lab\\visitor", "dstuser": "target"},
        {"url": "/path"},
        {},
    ],
)
def test_alert(packs, data, indexed):
    stamp = "2025-01-01T00:00:00.000+0000"
    raw = {
        "timestamp": stamp,
        "rule": {"id": "12", "level": 4, "groups": ["local"], "description": "Rule"},
        "agent": {"id": "007", "name": "work.example"},
        "full_log": "payload",
        "data": data,
    }
    if indexed:
        raw["@timestamp"] = stamp
    ev = mapped(packs, raw)
    expected = {
        "time": 1735689600000,
        "category_uid": 2,
        "class_uid": 2004,
        "severity_id": 0,
        "activity_id": 1,
        "type_uid": 200401,
        "metadata": {
            "original_time": stamp,
            "product": {"name": "wazuh-alerts"},
            "version": VERSION,
            "profiles": [],
            "log_level": "4",
        },
        "finding_info": {"uid": "12", "title": "Rule", "types": ["local"]},
        "device": {"type_id": 0, "name": "work.example", "hostname": "work", "uid": "007"},
        "raw_data": "payload",
    }
    evidence = {}
    if "srcip" in data:
        evidence["src_endpoint"] = {"ip": "192.0.2.1"}
    if "dstip" in data:
        evidence["dst_endpoint"] = {"ip": "192.0.2.2"}
    if "srcuser" in data:
        evidence["actor"] = {"user": {"name": "visitor", "domain": "lab"}}
    if "dstuser" in data:
        evidence["user"] = {"name": data["dstuser"]}
    if "url" in data:
        evidence["url"] = {"url_string": "/path"}
    if evidence:
        expected["evidences"] = [evidence]
    rest = []
    if not data:
        rest.append(("data", "{}"))
    if indexed:
        rest.append(("@timestamp", stamp))
    if rest:
        expected["unmapped"] = {
            f"f{i}": {"name": k, "value": v} for i, (k, v) in enumerate(rest, 1)
        }
    assert ev.event == expected
    assert ev.observables["action"] == raw["rule"]["description"]
    assert ev.flagged[0] == "raw_data"
    assert ev.observables["user"] == ("visitor" if "srcuser" in data or "dstuser" in data else None)


def test_notification_rule(packs):
    raw = {
        "timestamp": "2026-01-19T09:52:40Z",
        "agent": {"name": "wazuh-server"},
        "rule": {"id": "553", "level": 7, "description": "File deleted."},
    }
    event = mapped(packs, raw)
    assert event.observables["action"] == raw["rule"]["description"]


def test_failed_logon(packs):
    raw = """<Event><System><Channel>Security</Channel><EventID>4625</EventID>
    <Computer>work.example</Computer><TimeCreated SystemTime="2025-01-01T00:00:00Z"/>
    <Security UserID="S-1-5-18"/></System><EventData>
    <Data Name="SubjectUserName">requester</Data><Data Name="TargetUserName">attempt</Data>
    <Data Name="TargetUserSid">S-1-0-0</Data><Data Name="TargetLogonId">0x0</Data>
    </EventData></Event>"""
    ev = mapped(packs, raw)
    assert ev.observables["user"] == "attempt"
    assert ev.event["actor"]["user"] == {"name": "requester"}
    assert ev.event["user"] == {"name": "attempt"}
    assert ev.event["status_id"] == 2
    assert "session" not in ev.event
    assert any(x["name"] == "System.Security.UserID" for x in ev.event["unmapped"].values())


def test_failed_call(packs):
    ev = mapped(
        packs,
        {
            "eventName": "CreateBucket",
            "eventTime": "2025-01-01T00:00:00Z",
            "eventSource": "s3.amazonaws.com",
            "sourceIPAddress": "service.example",
            "userIdentity": {"type": "AWSService", "invokedBy": "service.example"},
            "errorCode": "Denied",
            "errorMessage": "untrusted",
        },
    )
    assert ev.event["status_id"] == 2
    assert ev.activity == "Create"
    assert ev.observables["src_ip"] is None
    assert "api.response.error_message" in ev.flagged


def test_observed_driver_load(packs):
    raw = r"""<Event><System><Provider Name="Microsoft-Windows-Sysmon"/>
    <EventID>6</EventID><Computer>work.example</Computer>
    <TimeCreated SystemTime="2025-01-01T00:00:00Z"/><Security UserID="S-1-5-18"/>
    </System><EventData><Data Name="ImageLoaded">C:\drivers\example.sys</Data>
    <Data Name="Hashes">SHA256=ABCD,MD5=1234</Data><Data Name="Signature">Example</Data>
    </EventData><RenderingInfo><Message>Load</Message></RenderingInfo></Event>"""
    ev = mapped(packs, raw)
    assert ev.class_name == "base_event"
    assert "actor" not in ev.event
    assert ev.observables["user"] is ev.observables["process"] is None
    assert ev.flagged[0] == "message"
    for value in (r"C:\drivers\example.sys", "SHA256=ABCD,MD5=1234", "Example"):
        assert value in ev.event["message"]


@pytest.mark.parametrize(
    ("code", "activity"), [("7036", "Start"), ("7040", "Reconfigure"), ("7045", "Create")]
)
def test_service_actor(packs, code, activity):
    key = "ServiceName" if code == "7045" else "param1"
    raw = f"""<Event><System><Provider Name="Service Control Manager"/>
    <EventID>{code}</EventID><Channel>System</Channel><Computer>work.example</Computer>
    <TimeCreated SystemTime="2025-01-01T00:00:00Z"/></System>
    <EventData><Data Name="{key}">Service</Data><Data Name="param2">running</Data>
    <Data Name="SubjectUserName">operator</Data><Data Name="AccountName">runner</Data>
    </EventData></Event>"""
    ev = mapped(packs, raw)
    assert ev.class_name == "windows_service_activity"
    assert ev.activity == activity
    assert ev.event["actor"] == {
        "application": {"name": "Service Control Manager"},
        "user": {"name": "operator"},
    }
    assert ev.observables["user"] == "operator"
    assert "actor.user.name" in ev.flagged


def test_service_export_without_subject(packs):
    raw = (
        "\nLogName=System\nSourceName=Microsoft-Windows-Service Control Manager\n"
        "EventCode=7036\nComputerName=work.example\nUser=NOT_TRANSLATED\n"
        "Message=The Example service entered the stopped state."
    )
    ev = mapped(
        packs, raw, "WinEventLog:System", ExportInfo("2025-01-01T00:00:00Z", "work", "System")
    )
    assert ev.activity == "Stop"
    assert ev.event["actor"] == {
        "application": {"name": "Microsoft-Windows-Service Control Manager"}
    }
    assert ev.observables["user"] is None
