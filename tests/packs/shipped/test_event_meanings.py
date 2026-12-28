# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the class and activity that the shipped packs give to known events."""

from pathlib import Path

import pytest

from hournull.cli import main
from hournull.packs import load_packs
from tests.intake.test_records import stored

from .test_native_records import DATE, PAIR, STAMP, mapped
from .test_windows_records import checked, xml


@pytest.fixture(scope="module")
def packs():
    return load_packs()


# Microsoft Sysinternals describes the event IDs in the Sysmon event list.
@pytest.mark.parametrize(
    "code,fields,cls,activity",
    [
        (
            13,
            dict(EventType="SetValue", TargetObject=r"HKLM\a\b", Details="x"),
            "registry_value_activity",
            "Set",
        ),
        (
            12,
            dict(EventType="CreateKey", TargetObject=r"HKLM\a"),
            "registry_key_activity",
            "Create",
        ),
        (23, dict(TargetFilename=r"C:\a.txt"), "file_activity", "Delete"),
    ],
)
def test_sysmon(packs, code, fields, cls, activity):
    ev = checked(packs, xml(code, dict(fields, ProcessId=4), "Microsoft-Windows-Sysmon"))
    assert (ev.class_name, ev.activity) == (cls, activity)


# Microsoft Learn documents the security events and StandardEventKeywords.
@pytest.mark.parametrize(
    "code,fields,cls,activity",
    [
        (
            4723,
            dict(SubjectUserName="bob", TargetUserName="bob"),
            "account_change",
            "Password Change",
        ),
        (1102, {}, "event_log_actvity", "Clear"),
    ],
)
def test_security_activity(packs, code, fields, cls, activity):
    ev = checked(packs, xml(code, fields))
    assert (ev.class_name, ev.activity) == (cls, activity)


def test_user_logoff(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sample = Path(__file__).with_name("logoff.xml")
    assert main(["ingest", "--dataset", "security", str(sample)]) == 0
    (row,) = stored()
    assert row["user"] == "dadmin"
    assert row["event"]["user"] == dict(name="dadmin", domain="CONTOSO", uid="S-1-5-21-1104")
    assert row["event"]["session"]["uid"] == "0x29b379"
    assert row["event"]["class_uid"] == 3002
    assert row["event"]["activity_id"] == 2


def test_audit_failure(packs):
    raw = xml(4723, dict(TargetUserName="bob")).replace(
        "</System>", "<Keywords>0x8010000000000000</Keywords></System>"
    )
    assert checked(packs, raw).event["status_id"] == 2


@pytest.mark.parametrize("code", [5156, 5157])
def test_filtering_platform(packs, code):
    ev = checked(packs, xml(code, dict(SourceAddress="10.0.0.10", DestAddress="10.0.0.100")))
    assert ev.observables["src_ip"] == "10.0.0.10"
    assert ev.observables["dst_ip"] == "10.0.0.100"


def test_service_state(packs):
    raw = xml(7036, dict(param1="Spooler", param2="stopped"), "Service Control Manager")
    ev = checked(packs, raw.replace("<Channel>Security", "<Channel>System"))
    assert (ev.class_name, ev.activity) == ("windows_service_activity", "Stop")


def test_console_login(packs):
    ev = mapped(
        packs,
        dict(
            eventTime=STAMP,
            eventName="ConsoleLogin",
            eventSource="signin.amazonaws.com",
            userIdentity=dict(userName="bob"),
            responseElements=dict(ConsoleLogin="Failure"),
        ),
    )
    assert ev.class_name == "authentication"
    assert ev.event["status_id"] == 2


def test_logout(packs):
    ev = mapped(
        packs, DATE + "tz=Z type=event subtype=system action=logout user=bob dstip=10.0.0.1"
    )
    assert (ev.class_name, ev.activity) == ("authentication", "Logoff")


@pytest.mark.parametrize("subtype", ["webfilter", "app-ctrl"])
def test_https(packs, subtype):
    ev = mapped(
        packs,
        DATE
        + PAIR
        + f"tz=Z type=utm subtype={subtype} service=HTTPS hostname=site.example url=/path",
    )
    assert ev.observables["url"] == "https://site.example/path"


def test_tls_server_name(packs):
    ev = mapped(
        packs,
        dict(
            timestamp=STAMP,
            event_type="tls",
            src_ip="10.0.0.9",
            dest_ip="192.0.2.1",
            tls=dict(sni="calendar.google.com", version="TLS 1.2"),
        ),
    )
    assert ev.observables["domain"] == "calendar.google.com"
