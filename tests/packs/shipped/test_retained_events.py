# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that unusual or incomplete records keep their values in a valid event."""

import json

import pytest

from hournull.packs import load_packs

from .test_native_records import DATE, PAIR, STAMP, mapped
from .test_windows_records import checked, text, xml


@pytest.fixture(scope="module")
def packs():
    return load_packs()


@pytest.mark.parametrize("extra", [{}, {"dstip": "192.0.2.9"}, {"url": "/a"}])
def test_long_address(packs, extra):
    name = "ec2-203-0-113-9.ap-southeast-1.compute.amazonaws.com"
    raw = dict(
        timestamp=STAMP,
        rule=dict(id="1", description="r"),
        agent=dict(name="web"),
        data=dict(srcip=name, **extra),
    )
    ev = mapped(packs, raw)
    assert dict(name="data.srcip", value=name) in ev.event["unmapped"].values()
    assert ev.observables["src_ip"] is None
    if extra:
        assert "src_endpoint" not in ev.event["evidences"][0]
        assert ev.observables["dst_ip" if "dstip" in extra else "url"] == next(iter(extra.values()))
    else:
        assert ev.event["evidences"] == []


def test_cloud_service(packs):
    name = "dynamodb.application-autoscaling.amazonaws.com"
    raw = dict(
        eventTime=STAMP,
        eventName="UpdateTable",
        eventSource="dynamodb.amazonaws.com",
        userAgent=name,
        sourceIPAddress=name,
    )
    ev = mapped(packs, raw)
    assert ev.event["src_endpoint"] == {"hostname": name}
    assert ev.observables["src_ip"] is None


@pytest.mark.parametrize(
    "tail", ["New Process ID: 0x1", r"Creator Process Name: C:\Windows\explorer.exe"]
)
def test_command_labels(packs, tail):
    msg = (
        "Process Information:\n\tNew Process ID: 0x740\n\tNew Process Name: cmd.exe\n"
        "\tCreator Process ID: 0xddc\n\tProcess Command Line: cmd /c evil.exe & rem \n\t" + tail
    )
    ev = checked(packs, text(4688, msg))
    assert ev.event["message"] == msg
    assert ev.event["process"]["pid"] == 0x740
    assert ev.event["actor"]["process"] == {"pid": 0xDDC}


@pytest.mark.parametrize("code", [4688, 4689, 5156, 5157, 7036, 7040, 7045])
def test_missing_labels(packs, code):
    msg = (
        "The Print Spooler service entered the paused state." if code == 7036 else "Keine Angaben."
    )
    line = text(code, msg)
    if code >= 7000:
        line = line.replace(
            "LogName=Security", "LogName=System\nSourceName=Service Control Manager"
        )
    ev = checked(packs, line)
    assert ev.class_name == "base_event" and ev.activity is None
    assert ev.event["message"] == msg


def test_port_without_address(packs):
    ev = checked(packs, xml(5156, dict(SourcePort=99, DestAddress="192.0.2.1", DestPort=443)))
    assert "src_endpoint" not in ev.event
    assert ev.event["dst_endpoint"] == dict(ip="192.0.2.1", port=443)
    assert dict(name="EventData.SourcePort", value="99") in ev.event["unmapped"].values()


@pytest.mark.parametrize("target", ["devname=fw", "dstip=192.0.2.2"])
@pytest.mark.parametrize("user", ["-", "N/A", "", r"LAB\-", None])
def test_unusual_login(packs, target, user):
    line = DATE + f'tz=Z type=event {target} action=login status=failed ui="ssh(203.0.113.5)"'
    if user is None:
        ev = mapped(packs, line)
        assert ev.class_name == "base_event"
        assert dict(name="ui", value="ssh(203.0.113.5)") in ev.event["unmapped"].values()
    else:
        ev = mapped(packs, line + f' user="{user}"')
        assert ev.class_name == "authentication"
        assert ev.event["user"] == dict(name=user)
        assert ev.event["status_id"] == 2


@pytest.mark.parametrize("action", ["blocked", "allowed"])
def test_sensor_action(packs, action):
    ev = mapped(
        packs,
        dict(
            timestamp=STAMP,
            event_type="alert",
            src_ip="192.0.2.1",
            alert=dict(action=action, signature_id=1, signature="alert"),
        ),
    )
    assert ev.event["action"] == action
    assert "status_id" not in ev.event


def test_credentials_target(packs):
    for line in (
        xml(4648, dict(TargetUserName="admin", TargetServerName="srv9.lab.local")),
        text(
            4648,
            "Account Whose Credentials Were Used:\n\tAccount Name: admin\n"
            "Target Server:\n\tTarget Server Name: srv9.lab.local",
        ),
    ):
        assert checked(packs, line).event["dst_endpoint"]["hostname"] == "srv9.lab.local"


@pytest.mark.parametrize("code", [4769, 4770])
def test_ticket_realm(packs, code):
    for name in ("bob", "a@b"):
        ev = checked(packs, xml(code, dict(TargetUserName=name + "@LAB.LOCAL")))
        assert ev.observables["user"] == name
        assert ev.event["user"] == dict(name=name, domain="LAB.LOCAL")


@pytest.mark.parametrize("kind", ["CreateKey", "DeleteKey", "SetValue", "DeleteValue"])
def test_registry_action(packs, kind):
    ev = mapped(packs, rf'registry_type={kind} pid=1 key_path="HKLM\a\b"', "WinRegistry")
    assert ev.observables["action"] == kind
    assert ev.observed["action"] == "metadata.event_code"
    assert "metadata.event_code" in ev.flagged


@pytest.mark.parametrize(
    "source", ["suricata-eve", "splunk-stream", "stream-list", "iis", "iis-export"]
)
@pytest.mark.parametrize(
    "status,expected",
    [(103, None), (203, 1), (226, 1), (305, None), (407, 2), (499, None), (511, 2), (599, None)],
)
def test_response_status(packs, source, status, expected):
    common = dict(timestamp=STAMP, src_ip="192.0.2.1", dest_ip="192.0.2.2")
    http = dict(hostname="evil.example:", url="/a", http_method="GET", status=status)
    stream = dict(common, endtime=STAMP, site="evil.example:", uri="/a", http_method="GET")
    line = f"2024-05-01 10:00:00 192.0.2.2 GET /a - 80 - 192.0.2.1 curl - {status} 0 0 5"
    header = (
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
        "c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"
    )
    if source == "suricata-eve":
        ev = mapped(packs, dict(common, event_type="http", http=http))
    elif source == "splunk-stream":
        ev = mapped(packs, dict(stream, status=str(status)))
    elif source == "stream-list":
        ev = mapped(packs, dict(stream, status=[status]))
    elif source == "iis-export":
        ev = mapped(packs, line, "iis")
    else:
        ev = mapped(packs, line, header=header)
    assert ev.event["http_response"]["code"] == status
    assert ev.event.get("status_id") == expected
    values = [str(v["value"]) for v in ev.event.get("unmapped", {}).values()]
    assert values.count(str(status)) == (1 if status in (499, 599) else 0)
    if not source.startswith("iis"):
        assert ev.observables["domain"] == "evil.example"


@pytest.mark.parametrize("action", ["server-rst", "client-rst", "ip-conn", "start"])
def test_traffic_action(packs, action):
    ev = mapped(packs, DATE + PAIR + "tz=Z type=traffic action=" + action)
    assert ev.event["action"] == action and "status_id" not in ev.event
    assert action not in [v["value"] for v in ev.event.get("unmapped", {}).values()]


def test_dns_over_https(packs):
    q = dict(rrname="evil.example", rrtype="A")
    answers = [dict(q, ttl=i, rdata=f"192.0.2.{i}") for i in range(1, 17)]
    dns = dict(version=3, type="response", queries=[q], answers=answers, rcode="NOERROR", id=1)
    ev = mapped(
        packs,
        dict(
            timestamp=STAMP,
            event_type="dns",
            http=dict(version="2"),
            dns=dns,
            src_ip="10.0.0.9",
            src_port=51000,
            dest_ip="192.0.2.53",
            dest_port=443,
        ),
    )
    assert ev.event["src_endpoint"] == dict(ip="10.0.0.9", port=51000)
    assert ev.event["dst_endpoint"] == dict(ip="192.0.2.53", port=443)
    assert ev.observables["domain"] == "evil.example"
    assert ev.event["answers"] == [
        dict(type="A", hostname="evil.example", ttl=i, rdata=f"192.0.2.{i}") for i in range(1, 17)
    ]


@pytest.mark.parametrize("code,channel", [(1102, "Security"), (104, "System")])
def test_cleared_by(packs, code, channel):
    line = (
        xml(code, {}, "Microsoft-Windows-Eventlog")
        .replace("Security", channel)
        .replace(
            "<EventData></EventData>",
            "<UserData><LogFileCleared><SubjectUserName>mallory</SubjectUserName>"
            "<SubjectDomainName>LAB</SubjectDomainName><SubjectUserSid>S-1-5-21</SubjectUserSid>"
            "</LogFileCleared></UserData>",
        )
    )
    ev = checked(packs, line)
    assert ev.observables["user"] == "mallory"
    assert ev.event["actor"]["user"] == dict(name="mallory", domain="LAB", uid="S-1-5-21")


@pytest.mark.parametrize(
    "code,fields",
    [
        (4688, dict(SubjectUserName="bob", NewProcessId="bad", NewProcessName="cmd")),
        (4688, dict(NewProcessId=4, ProcessId="bad", ParentProcessName="shell")),
        (4689, dict(SubjectUserName="bob", ProcessId="bad", ProcessName="cmd")),
        (5156, dict(SourceAddress="x" * 52, SourcePort=40)),
        (4648, dict(TargetUserName="jane")),
    ],
)
def test_incomplete_xml(packs, code, fields):
    raw = xml(code, fields)
    if code == 4648:
        raw = raw.replace("<Computer>pc1</Computer>", "")
    ev = checked(packs, raw)
    assert ev.class_name == "base_event" and ev.activity is None
    rest = {v["name"]: v["value"] for v in ev.event["unmapped"].values()}
    for key, value in fields.items():
        if key != "SubjectUserName":
            assert rest["EventData." + key] == str(value)


@pytest.mark.parametrize(
    "code,fields",
    [
        (1, dict(ProcessId="bad", Image="new.exe", User="bob", ParentProcessId=6, ParentImage="a")),
        (1, dict(ProcessId=4, Image="new.exe", ParentImage="shell.exe")),
        (3, dict(ProcessId=4, Image="a.exe", SourcePort=40, DestinationIp="x" * 52)),
        (8, dict(SourceProcessId=4, SourceImage="a.exe", TargetImage="b.exe")),
        (11, dict(ProcessId=4, Image="a.exe", TargetFilename="")),
        (13, dict(ProcessId=4, EventType="SetValue", Details="x")),
        (22, dict(QueryName="evil.example")),
        (23, dict(ProcessId=4, TargetFilename="a.txt")),
        (23, {}),
    ],
)
def test_incomplete_sysmon(packs, code, fields):
    raw = xml(code, fields, "Microsoft-Windows-Sysmon")
    if code in (22, 23):
        raw = raw.replace("<Computer>pc1</Computer>", "")
    ev = checked(packs, raw)
    assert ev.class_name == "base_event" and ev.activity is None
    kept = {str(v["value"]) for v in ev.event.get("unmapped", {}).values()}
    actor = ev.event.get("actor", {})
    kept |= {str(actor.get("process", {}).get(key)) for key in ("pid", "path")}
    kept.add(str(actor.get("user", {}).get("name")))
    assert {str(value) for value in fields.values() if value} <= kept
    assert ev.observables["domain"] is None
    # A start names the process that it starts and the parent, and is found by neither.
    assert code != 1 or ev.observables["process"] is None


@pytest.mark.parametrize(
    "code,fields",
    [
        (7, dict(ImageLoaded="l.dll", Image="a.exe", User="LAB\\")),
        (7, dict(ImageLoaded="l.dll", Image="a.exe", User="LAB\\-")),
        (10, dict(SourceImage="a.exe", TargetProcessId=8, SourceUser="LAB\\")),
        (1, dict(ProcessID="bad", ProcessId=45, Image="a.exe", User="bob")),
        (5, dict(ProcessId="bad", Image="a.exe", User="bob")),
        (12, dict(ProcessId=4, EventType="CreateKey", TargetObject="-")),
    ],
)
def test_unusable_sysmon_value(packs, code, fields):
    ev = checked(packs, xml(code, fields, "Microsoft-Windows-Sysmon"))
    assert ev.class_name == "base_event"
    kept = json.dumps(ev.event)
    assert all(json.dumps(str(value))[1:-1] in kept for value in fields.values())


@pytest.mark.parametrize("code", [8, 10])
@pytest.mark.parametrize("host", [True, False])
def test_incomplete_access(packs, code, host):
    fields = dict(SourceProcessId=42, SourceImage="a.exe", SourceUser="LAB\\bob", TargetImage="b")
    if not host:
        fields["TargetProcessId"] = 43
    raw = xml(code, fields, "Microsoft-Windows-Sysmon")
    ev = checked(packs, raw if host else raw.replace("<Computer>pc1</Computer>", ""))
    assert ev.class_name == "base_event"
    assert ev.observables["process"] == "a.exe" and ev.observables["user"] == "bob"
    assert ev.event["actor"]["process"] == dict(pid=42, path="a.exe")


@pytest.mark.parametrize(
    "code,fields",
    [
        (10, dict(SourceUser="bob", TargetProcessId=8)),
        (1, dict(ProcessId=4, Image="a.exe", LogonId="0x3e7")),
    ],
)
def test_barely_complete_sysmon(packs, code, fields):
    ev = checked(packs, xml(code, fields, "Microsoft-Windows-Sysmon"))
    assert ev.class_name == "process_activity"


def test_sysmon_host_without_address(packs):
    raw = xml(3, dict(DestinationHostname="b", DestinationPort=443), "Microsoft-Windows-Sysmon")
    ev = checked(packs, raw)
    assert ev.class_name == "network_activity"
    assert ev.event["dst_endpoint"] == dict(hostname="b", port=443)


def test_sysmon_process_of_base_event(packs):
    raw = xml(11, dict(ProcessId=4, Image="a.exe"), "Microsoft-Windows-Sysmon")
    ev = checked(packs, raw)
    assert ev.class_name == "base_event" and ev.observables["process"] == "a.exe"


def test_sysmon_process_without_id(packs):
    fields = dict(ProcessId=4, Image="new.exe", User="bob", ParentImage="shell.exe")
    ev = checked(packs, xml(1, fields, "Microsoft-Windows-Sysmon"))
    assert ev.class_name == "process_activity"
    assert ev.event["process"]["pid"] == 4 and ev.observables["process"] == "new.exe"
    assert ev.event["actor"] == {"user": {"name": "bob"}}
    assert "shell.exe" in {v["value"] for v in ev.event["unmapped"].values()}
    fields = dict(Image="a.exe", User="bob", TargetFilename="a.txt")
    ev = checked(packs, xml(11, fields, "Microsoft-Windows-Sysmon"))
    assert ev.class_name == "file_activity" and ev.observables["process"] is None


def test_search_for_incomplete_sysmon(packs):
    fields = dict(ProcessId=4, Image="a.exe", User="LAB\\bob", TargetFilename="", Hashes="MD5=ab")
    ev = checked(packs, xml(11, fields, "Microsoft-Windows-Sysmon"))
    assert ev.class_name == "base_event"
    assert ev.observables["user"] == "bob" and ev.observables["process"] == "a.exe"
    assert ev.observables["file_hash"] is None


def test_sysmon_process_with_guid(packs):
    guid = "{11111111-2222-3333-4444-555555555555}"
    ev = checked(
        packs, xml(11, dict(ProcessGuid=guid, TargetFilename="a.txt"), "Microsoft-Windows-Sysmon")
    )
    assert ev.class_name == "file_activity" and ev.event["actor"]["process"]["uid"] == guid


@pytest.mark.parametrize("address", [{}, {"SourceIp": "x" * 52}])
def test_sysmon_port_without_address(packs, address):
    fields = dict(**address, SourcePort=40, DestinationIp="192.0.2.1", DestinationPort=443)
    ev = checked(packs, xml(3, fields, "Microsoft-Windows-Sysmon"))
    assert ev.class_name == "network_activity" and "src_endpoint" not in ev.event
    assert ev.event["dst_endpoint"] == dict(ip="192.0.2.1", port=443)
    assert "40" in {v["value"] for v in ev.event["unmapped"].values()}


def test_remaining_endpoint(packs):
    raw = xml(5157, dict(SourceAddress="x" * 52, SourcePort=40, DestAddress="192.0.2.1"))
    ev = checked(packs, raw)
    assert ev.class_name == "network_activity"
    assert ev.observables["dst_ip"] == "192.0.2.1"
    assert "src_endpoint" not in ev.event
    assert {"40", "x" * 52} <= {v["value"] for v in ev.event["unmapped"].values()}


@pytest.mark.parametrize(
    "raw",
    [
        xml(4688, dict(SubjectUserName="bob", NewProcessId=4, NewProcessName="cmd")),
        xml(7045, dict(ServiceName="s", ImagePath="s.exe"), "Service Control Manager").replace(
            "<Channel>Security", "<Channel>System"
        ),
    ],
)
def test_event_without_computer(packs, raw):
    assert checked(packs, raw).class_name != "base_event"
    ev = checked(packs, raw.replace("<Computer>pc1</Computer>", ""))
    assert ev.class_name == "base_event" and ev.activity is None


def test_login_port_without_address(packs):
    fields = dict(TargetUserName="bob", LogonType=3, IpAddress="x" * 52, IpPort=40)
    ev = checked(packs, xml(4624, fields))
    assert ev.class_name == "authentication" and "src_endpoint" not in ev.event
    assert {"40", "x" * 52} <= {v["value"] for v in ev.event["unmapped"].values()}


def test_connection_program_without_id(packs):
    fields = dict(Application="a.exe", SourceAddress="192.0.2.1", DestAddress="192.0.2.2")
    ev = checked(packs, xml(5156, fields))
    assert ev.class_name == "network_activity"
    assert "a.exe" in {v["value"] for v in ev.event["unmapped"].values()}


@pytest.mark.parametrize("uri", ["/a", "http://example.org/a"])
@pytest.mark.parametrize("code", [103, 407])
def test_repeated_request_and_response(packs, uri, code):
    raw = dict(
        timestamp=STAMP,
        endtime=STAMP,
        src_ip="192.0.2.1",
        site=["example.org"],
        http_method=["GET"],
        uri=uri,
        status=[code, 201],
    )
    ev = mapped(packs, raw)
    assert ev.event["http_response"]["code"] == code
    assert ev.event.get("status_id") == (2 if code == 407 else None)
    assert dict(name="status.1", value=201) in ev.event["unmapped"].values()
