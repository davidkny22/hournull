# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the shipped packs on Windows events in XML and in Splunk text exports."""

import pytest

from hournull.intake import ExportInfo, RawRecord
from hournull.intake.events import check, identifiers
from hournull.packs import convert, load_packs
from hournull.packs.win_message import labels

STAMP = "2024-05-01T10:00:00Z"


@pytest.fixture(scope="module")
def packs():
    return load_packs()


def xml(code, values, provider="Security"):
    """Return a Windows event in XML with these data values."""
    data = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in values.items())
    return (
        f'<Event><System><Provider Name="{provider}"/><EventID>{code}</EventID>'
        f'<TimeCreated SystemTime="{STAMP}"/><Channel>Security</Channel><Computer>pc1</Computer>'
        f"</System><EventData>{data}</EventData></Event>"
    )


def text(code, message):
    """Return a Windows event in the text form of a Splunk export."""
    return f"header\nLogName=Security\nComputerName=dc1\nEventCode={code}\nMessage={message}"


def checked(packs, line):
    """Convert a Windows event and return the result, which must be valid."""
    native = line.startswith("<")
    r = RawRecord(
        line,
        None if native else "WinEventLog:Security",
        1,
        None,
        None,
        None if native else ExportInfo(STAMP, "dc1", "Security"),
    )
    result = convert(r, packs)
    (item,) = result.events
    entry = check(item, result.pack, identifiers(), {})
    assert not isinstance(entry, str), entry
    return item


@pytest.mark.parametrize(
    "code,heading",
    [(4720, "New Account"), (4740, "Account That Was Locked Out"), (4724, "Target Account")],
)
def test_account_changes(packs, code, heading):
    line = text(code, f"Subject:\n\tAccount Name: admin\n{heading}:\n\tAccount Name: bob")
    ev = checked(packs, line)
    assert ev.class_name == "account_change"
    assert ev.event["user"] == {"name": "bob"}
    assert ev.observables["user"] == "admin"


@pytest.mark.parametrize("code", [4648, 4768, 4769, 4770, 4771])
def test_ticket(packs, code):
    section = "Account Whose Credentials Were Used" if code == 4648 else "Account Information"
    addr, port = ("Network Address", "Port") if code == 4648 else ("Client Address", "Client Port")
    line = text(
        code,
        f"{section}:\n\tAccount Name: bob\n"
        f"Network Information:\n\t{addr}: ::ffff:10.0.0.9\n\t{port}: 49273",
    )
    ev = checked(packs, line)
    assert ev.observables["user"] == "bob"
    assert ev.observables["src_ip"] == "10.0.0.9"
    assert ev.event["src_endpoint"]["port"] == 49273
    assert ev.class_name == "authentication"


@pytest.mark.parametrize("name", ["", "-"])
@pytest.mark.parametrize("native", [True, False])
def test_anonymous(packs, name, native):
    if native:
        sid = "S-1-0-0"
        line = xml(4625, dict(TargetUserName=name, TargetUserSid=sid, IpAddress="203.0.113.66"))
    else:
        sid = "NULL SID"
        line = text(
            4625,
            f"Account For Which Logon Failed:\n\tAccount Name: {name}\n"
            f"\tSecurity ID: {sid}\n"
            "Network Information:\n\tSource Network Address: 203.0.113.66",
        )
    ev = checked(packs, line)
    assert ev.event["user"] == {"uid": sid}
    assert ev.observables["user"] is None
    assert ev.observables["src_ip"] == "203.0.113.66"
    assert ev.event["status_id"] == 2


@pytest.mark.parametrize("code", [4625, 4740])
def test_no_identity(packs, code):
    ev = checked(packs, xml(code, dict(TargetUserName="-", IpAddress="203.0.113.66")))
    assert ev.class_name == "base_event"
    assert "203.0.113.66" in [v["value"] for v in ev.event["unmapped"].values()]


def test_caller_computer(packs):
    ev = checked(
        packs,
        xml(4740, dict(SubjectUserName="admin", TargetUserName="bob", TargetDomainName="WIN81")),
    )
    assert ev.event["user"] == {"name": "bob"}
    assert {"name": "EventData.TargetDomainName", "value": "WIN81"} in ev.event["unmapped"].values()


@pytest.mark.parametrize("separator", ["\u2028", "\x85", "\v", "\n"])
def test_duplicate(packs, separator):
    msg = (
        "Account For Which Logon Failed:\n\tAccount Name: bob\nNetwork Information:\n"
        f"\tWorkstation Name: pc{separator}\tSource Network Address: 10.0.0.5\n"
        "\tSource Network Address: 203.0.113.66"
    )
    ev = checked(packs, text(4625, msg))
    assert ev.event["message"] == msg
    assert ev.observables["src_ip"] == (None if separator == "\n" else "203.0.113.66")
    assert labels("C:\\folder\nC:\\other") == {}


@pytest.mark.parametrize("prefix", ["Security", "Microsoft-Windows-Sysmon"])
def test_xml_error(packs, prefix):
    line = xml(1, dict(CommandLine="bad\x01"), prefix)
    conversion = convert(RawRecord(line, None, 1, None, None, None), packs)
    (item,) = conversion.events
    assert check(item, conversion.pack, identifiers(), {}) == "The event XML is invalid."


@pytest.mark.parametrize("suffix", ["GUID", "Guid"])
def test_process_access(packs, suffix):
    data = {
        "SourceProcess" + suffix: "source",
        "TargetProcess" + suffix: "target",
        "SourceProcessId": "4",
        "TargetProcessID": "8",
    }
    ev = checked(packs, xml(10, data, "Microsoft-Windows-Sysmon"))
    assert ev.event["actor"]["process"] == dict(uid="source", pid=4)
    assert ev.event["process"] == dict(uid="target", pid=8)


@pytest.mark.parametrize(
    "cmd",
    [
        "backup.exe /since 2024-04-30 /full",
        "evil.exe type=event -x",
        "tool date=2020-01-01 time=00:00:00 type=traffic",
    ],
)
def test_command_text(packs, cmd):
    line = xml(
        4688,
        dict(
            SubjectUserName="bob",
            NewProcessId="7",
            NewProcessName="tool",
            ProcessId="4",
            ParentProcessName="shell",
            CommandLine=cmd,
        ),
    )
    ev = checked(packs, line)
    assert ev.observables["process"] == "tool"
    assert ev.event["actor"]["process"]["path"] == "shell"
    line = xml(
        1,
        dict(ProcessId="7", Image="tool", User="bob", CommandLine=cmd),
        "Microsoft-Windows-Sysmon",
    )
    assert checked(packs, line).event["process"]["cmd_line"] == cmd
