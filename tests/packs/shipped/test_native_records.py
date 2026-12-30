# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the shipped packs on records in the native form of each product."""

import pytest

from hournull.intake import ExportInfo, RawRecord
from hournull.intake.events import check, identifiers
from hournull.packs import convert, load_packs

STAMP = "2024-05-01T10:00:00Z"
DATE = "date=2024-05-01 time=10:00:00 "
PAIR = "srcip=10.0.0.9 dstip=1.1.1.1 "
EXPORT = ExportInfo(STAMP, "sensor", "udp")


@pytest.fixture(scope="module")
def packs():
    return load_packs()


def mapped(packs, data, source=None, header=None):
    """Convert a record with the matching pack and return its event, which must be valid."""
    raw = RawRecord(data, source, 1, header, None, EXPORT if source else None)
    c = convert(raw, packs)
    (ev,) = c.events
    entry = check(ev, c.pack, identifiers(), {})
    assert not isinstance(entry, str), entry
    return ev


@pytest.mark.parametrize(
    "prefix", ["", "<189>", "Aug 05 06:28:35 192.168.250.1 ", "<189>2024-05-01T10:00:00Z fw "]
)
def test_firewall_clock(packs, prefix):
    line = prefix + DATE + "type=traffic " + PAIR
    for source in (None, "fgt_traffic"):
        ev = mapped(packs, line + 'tz="-0700" eventtime=1557513467369913239', source)
        assert ev.instant.isoformat() == "2019-05-10T18:37:47.369913+00:00"
        assert mapped(packs, line + "tz=-0700", source).instant.hour == 17
    assert mapped(packs, line, "fgt_traffic").instant.hour == 10
    c = convert(RawRecord(line, None, 1, None, None, None), packs)
    (item,) = c.events
    assert "no time zone" in check(item, c.pack, identifiers(), {})


def test_export_collision(packs):
    line = DATE + (
        "tz=+0000 devname=fw1 type=utm subtype=webfilter "
        + PAIR
        + 'hostname=a.example url="/a" export.time=2031-01-01T00:00:00Z '
        'export.host=other export.source=forged x="'
    )
    ev = mapped(packs, line)
    assert ev.instant.year == 2024
    assert ev.event["metadata"]["loggers"] == [{"name": "fw1"}]
    assert "log_name" not in ev.event["metadata"]
    rest = {p["name"]: p["value"] for p in ev.event["unmapped"].values()}
    assert rest["export.host"] == "other" and rest["export.source"] == "forged"


@pytest.mark.parametrize("subtype", ["dns", "ssl", "ssh", "dlp", "anomaly", "waf"])
def test_other_utm(packs, subtype):
    ev = mapped(packs, DATE + PAIR + f"tz=Z type=utm subtype={subtype} action=block")
    assert ev.class_name == "network_activity"
    assert ev.observables["src_ip"] == "10.0.0.9"
    assert ev.observables["dst_ip"] == "1.1.1.1"
    assert ev.event["status_id"] == 2


@pytest.mark.parametrize(
    "kind", ["type=traffic", "type=utm subtype=app-ctrl", "type=utm subtype=webfilter"]
)
def test_host_only(packs, kind):
    ev = mapped(packs, DATE + PAIR + kind + " tz=Z hostname=site.test:8080")
    assert ev.observables["domain"] == "site.test"
    assert ev.observables["url"] == "site.test:8080"
    assert ev.event.get("http_request", ev.event)["url"]["port"] == 8080


def test_login(packs):
    line = (
        DATE + r'tz=Z type=event action=login user="first\second\admin" ui=console status=success'
    )
    assert mapped(packs, line).class_name == "base_event"
    for extra in (" dstip=172.16.200.2", " devname=fw"):
        ev = mapped(packs, line + extra)
        assert ev.class_name == "authentication"
        assert ev.event["user"] == {"name": r"first\second\admin"}
        assert dict(name="ui", value="console") in ev.event["unmapped"].values()
    ev = mapped(
        packs,
        DATE + 'eventtime=1557513467 type=event user=admin ui="ssh(172.16.200.254)" '
        "srcip=172.16.200.254 dstip=172.16.200.2 action=login status=success",
    )
    assert ev.observables["src_ip"] == "172.16.200.254"
    assert ev.observables["dst_ip"] == "172.16.200.2"


@pytest.mark.parametrize(
    "path",
    [
        "/shell.aspx/a\xa0b",
        "/x\xa0date=2020-01-01\xa0time=00:00:00\xa0type=traffic\xa0srcip=1.2.3.4",
        "/a\u2003b",
        "/a\tb",
    ],
)
def test_iis_spaces(packs, path):
    header = (
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
        "c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus sc-win32-status time-taken"
    )
    line = (
        f"2024-05-01 10:00:00 10.0.0.1 GET {path} - 80 first\\second\\admin "
        "203.0.113.66 curl/8 - 200 0 0 5"
    )
    for ev in [mapped(packs, line, header=header), mapped(packs, line, "iis")]:
        assert ev.observables["url"] == path
        assert ev.observables["user"] == r"first\second\admin"
        assert ev.observables["src_ip"] == "203.0.113.66"


def test_web(packs):
    common = dict(timestamp=STAMP, src_ip="10.0.0.9", dest_ip="1.1.1.1")
    ev = mapped(
        packs,
        dict(common, event_type="http", http={"hostname": "a.example:8080", "http_method": "GET"}),
    )
    assert ev.observables["domain"] == "a.example"
    assert ev.event["http_request"]["url"]["port"] == 8080
    assert ev.observables["url"] == "http://a.example:8080"
    for site in ("a.example:1337", ["a.example:1337"]):
        ev = mapped(
            packs, dict(common, site=site, endtime=STAMP, uri="/", bytes_in=762, bytes_out=2098748)
        )
        assert ev.event["traffic"] == dict(bytes_in=2098748, bytes_out=762)
        assert ev.observables["domain"] == "a.example"
        assert ev.observables["url"] == "http://a.example:1337/"
        assert ev.event["http_request"]["url"]["port"] == 1337


def test_dns(packs):
    common = dict(timestamp=STAMP, src_ip="10.0.0.9", dest_ip="1.1.1.1")
    for side in ("src_ip", "dest_ip"):
        ev = mapped(packs, dict(timestamp=STAMP, event_type="ssh", **{side: common[side]}))
        assert ev.class_name == "network_activity"
        assert ev.observables["src_ip" if side == "src_ip" else "dst_ip"] == common[side]
    query = dict(rrname="evil.example", rrtype="A")
    dns = dict(version=3, type="request", id=1, queries=[query])
    request = mapped(packs, dict(common, event_type="dns", dns=dns))
    assert request.observables["domain"] == "evil.example"
    assert request.observables["src_ip"] == "10.0.0.9"
    dns.update(type="response", rcode="NOERROR", answers=[dict(query, rdata="9.9.9.9")])
    reply = mapped(packs, dict(common, event_type="dns", dns=dns))
    assert reply.observables["src_ip"] == "1.1.1.1"
    assert reply.observables["dst_ip"] == "10.0.0.9"
    assert reply.observables["domain"] == "evil.example"
    assert reply.event["answers"] == [dict(type="A", hostname="evil.example", rdata="9.9.9.9")]


@pytest.mark.parametrize("kind", ["SetValue", "CreateKey", "RenameKey"])
def test_failed_registry(packs, kind):
    line = (
        f'registry_type={kind} event_status="(5)Access is denied." '
        r'pid=4 process_image="c:\x.exe" key_path="HKLM\a\b" data_type=REG_SZ data="value"'
    )
    ev = mapped(packs, line, "WinRegistry")
    assert ev.event["status_id"] == 2
    assert ev.event["status_detail"] == "(5)Access is denied."
    assert not any(x["value"] == "(5" for x in ev.event.get("unmapped", {}).values())
    if kind == "RenameKey":
        assert ev.class_name == "base_event"


def test_registry_without_a_host(packs):
    r = RawRecord(
        "registry_type=QueryKey", "WinRegistry", 1, None, None, ExportInfo(STAMP, None, None)
    )
    c = convert(r, packs)
    (item,) = c.events
    entry = check(item, c.pack, identifiers(), {})
    assert not isinstance(entry, str), entry
    assert item.class_name == "base_event"
    assert "device" not in item.event


@pytest.mark.parametrize("key", ["srcuser", "dstuser"])
def test_wazuh_user(packs, key):
    name = r"first\second\admin"
    ev = mapped(
        packs, dict(timestamp=STAMP, rule=dict(id="1"), agent=dict(name="host"), data={key: name})
    )
    assert ev.observables["user"] == name
    user = ev.event["evidences"][0]
    assert user.get("actor", user)["user"] == {"name": name}


WINDOWS = {"targetUserName": "kim", "targetDomainName": "LAB", "ipAddress": "203.0.113.9"}
SUBJECT = {"subjectUserName": "kim", "subjectDomainName": "LAB"}


@pytest.mark.parametrize(
    ("data", "columns", "domain"),
    [
        (
            {
                "win": {
                    "eventdata": WINDOWS
                    | {"subjectUserName": "WEB1$", "subjectDomainName": "OTHER"}
                }
            },
            "su",
            "LAB",
        ),
        (
            {
                "win": {
                    "eventdata": SUBJECT
                    | {"targetUserName": "-", "targetDomainName": "-", "ipAddress": "-"}
                }
            },
            "u",
            "LAB",
        ),
        (
            {
                "win": {
                    "eventdata": WINDOWS
                    | {
                        "targetDomainName": "-",
                        "subjectUserName": "WEB1$",
                        "subjectDomainName": "OTHER",
                    }
                }
            },
            "su",
            None,
        ),
        (
            {
                "win": {
                    "eventdata": {
                        "user": "LAB\\kim",
                        "sourceIp": "203.0.113.9",
                        "destinationIp": "10.0.0.5",
                    }
                }
            },
            "sdu",
            "LAB",
        ),
        ({"src_ip": "203.0.113.9", "dest_ip": "10.0.0.5"}, "sd", None),
        (
            {"aws": {"sourceIPAddress": "203.0.113.9", "userIdentity": {"userName": "kim"}}},
            "su",
            None,
        ),
    ],
    ids=[
        "logon",
        "logon without a target",
        "target without a domain",
        "sysmon",
        "suricata",
        "cloudtrail",
    ],
)
def test_wazuh_columns(packs, data, columns, domain):
    ev = mapped(packs, dict(timestamp=STAMP, rule=dict(id="1"), agent=dict(name="host"), data=data))
    found = {"s": ("src_ip", "203.0.113.9"), "d": ("dst_ip", "10.0.0.5"), "u": ("user", "kim")}
    expected = dict(found[c] for c in columns)
    assert {k: ev.observables.get(k) for k, _ in found.values()} == dict.fromkeys(
        ("src_ip", "dst_ip", "user")
    ) | expected
    if "u" in columns:
        user = ev.event["evidences"][0]["user"]
        assert user == {"name": "kim"} | ({"domain": domain} if domain else {})
        assert "evidences.0.user" in ev.flagged


@pytest.mark.parametrize(
    ("data", "user", "kept"),
    [
        ({"targetUserName": "LAB\\kim"}, {"name": "kim", "domain": "LAB"}, {}),
        (
            {"targetUserName": "LAB\\kim", "targetDomainName": "-"},
            {"name": "kim", "domain": "LAB"},
            {"targetDomainName": "-"},
        ),
        (
            {"targetUserName": "kim", "subjectUserName": "OTHER\\lee"},
            {"name": "kim"},
            {"subjectUserName": "OTHER\\lee"},
        ),
        (
            {"targetUserName": "kim", "user": "OTHER\\lee"},
            {"name": "kim"},
            {"user": "OTHER\\lee"},
        ),
        ({"subjectUserName": "LAB\\kim"}, {"name": "kim", "domain": "LAB"}, {}),
        (
            {"targetUserName": "N/A", "subjectUserName": "kim", "subjectDomainName": "LAB"},
            {"name": "kim", "domain": "LAB"},
            {"targetUserName": "N/A"},
        ),
        ({"subjectUserName": "N/A"}, None, {"subjectUserName": "N/A"}),
        ({"subjectUserName": ""}, None, {}),
        (
            {"targetUserName": "-", "targetDomainName": "LAB"},
            None,
            {"targetUserName": "-", "targetDomainName": "LAB"},
        ),
        (
            {"subjectUserName": "-", "subjectDomainName": "LAB"},
            None,
            {"subjectUserName": "-", "subjectDomainName": "LAB"},
        ),
    ],
    ids=[
        "domain in the name",
        "no domain field",
        "target and subject",
        "target and user",
        "subject alone",
        "subject and no target",
        "no name",
        "empty name",
        "target with a domain alone",
        "subject with a domain alone",
    ],
)
def test_wazuh_accounts(packs, data, user, kept):
    data = {"win": {"eventdata": data | {"ipAddress": "203.0.113.9"}}}
    ev = mapped(packs, dict(timestamp=STAMP, rule=dict(id="1"), agent=dict(name="host"), data=data))
    left = {f["name"].rpartition(".")[2]: f["value"] for f in ev.event.get("unmapped", {}).values()}
    assert ev.event["evidences"][0].get("user") == user
    assert left == kept


def test_wazuh_target_of_a_login(packs):
    data = {"dstuser": "kim", "win": {"eventdata": {"targetUserName": "OTHER\\lee"}}}
    ev = mapped(packs, dict(timestamp=STAMP, rule=dict(id="1"), agent=dict(name="host"), data=data))
    assert ev.event["evidences"][0]["user"] == {"name": "kim"}
    assert "OTHER\\\\lee" in ev.event["unmapped"]["f1"]["value"]


def test_wazuh_keeps_what_it_does_not_use(packs):
    data = {
        "srcip": "192.0.2.1",
        "src_ip": "203.0.113.9",
        "win": {"eventdata": WINDOWS | SUBJECT | {"subjectDomainName": "OTHER"}},
    }
    ev = mapped(packs, dict(timestamp=STAMP, rule=dict(id="1"), agent=dict(name="host"), data=data))
    assert ev.observables["src_ip"] == "192.0.2.1"
    assert {field["name"]: field["value"] for field in ev.event["unmapped"].values()} == {
        "data.src_ip": "203.0.113.9",
        "data.win.eventdata.ipAddress": "203.0.113.9",
        "data.win.eventdata.subjectUserName": "kim",
        "data.win.eventdata.subjectDomainName": "OTHER",
    }


VPN = (
    'type="event" subtype="vpn" logid="0101039424" devname="fw" eventtime=1557513467 '
    'action="{}" remip=203.0.113.9 user="{}" msg="A message" '
)


@pytest.mark.parametrize(
    ("line", "kind", "activity", "status", "user"),
    [
        (VPN.format("tunnel-up", "LAB\\kim"), "tunnel_activity", 1, 0, "kim"),
        (VPN.format("tunnel-down", "kim"), "tunnel_activity", 2, 0, "kim"),
        (
            VPN.format("negotiate", "N/A") + 'xauthuser="kim" locip=10.0.0.5 status="success"',
            "tunnel_activity",
            99,
            1,
            "kim",
        ),
        (VPN.format("ssl-login-fail", "kim"), "authentication", 1, 2, "kim"),
        (VPN.format("ssl-login-fail", "N/A"), "authentication", 1, 2, "n/a"),
    ],
)
def test_vpn(packs, line, kind, activity, status, user):
    ev = mapped(packs, DATE + line)
    assert ev.class_name == kind
    assert ev.event["activity_id"] == activity
    assert ev.event.get("status_id", 0) == status
    assert ev.observables["src_ip"] == "203.0.113.9"
    assert ev.observables.get("dst_ip") == ("10.0.0.5" if "locip" in line else None)
    assert ev.observables["user"] == user
    assert "user.name" in ev.flagged


@pytest.mark.parametrize(
    ("users", "user", "kept"),
    [
        ('user="kim" xauthuser="LAB\\lee"', {"name": "kim"}, {"xauthuser": "LAB\\lee"}),
        ('user="N/A" xauthuser="LAB\\lee"', {"name": "lee", "domain": "LAB"}, {"user": "N/A"}),
        ('xauthuser="LAB\\lee"', {"name": "lee", "domain": "LAB"}, {}),
        ('user="LAB\\kim"', {"name": "kim", "domain": "LAB"}, {}),
    ],
    ids=["both", "an empty one", "only xauthuser", "only user"],
)
def test_vpn_users(packs, users, user, kept):
    line = f'type="event" subtype="vpn" tz="+0000" action="negotiate" remip=203.0.113.9 {users}'
    ev = mapped(packs, DATE + line)
    left = {field["name"]: field["value"] for field in ev.event["unmapped"].values()}
    assert ev.event["user"] == user
    assert {name: value for name, value in left.items() if "user" in name} == kept


def test_vpn_without_an_address(packs):
    ev = mapped(packs, DATE + 'type="event" subtype="vpn" tz="+0000" action="shutdown"')
    assert ev.class_name == "base_event"


@pytest.mark.parametrize(
    ("line", "title"),
    [
        (
            'subtype="virus" eventtype="outbreak-prevention" virus="503e99fe" filename="a.exe"',
            "503e99fe",
        ),
        ('subtype="ips" eventtype="signature" attack="Some.Attack"', "Some.Attack"),
    ],
)
def test_block_without_a_number(packs, line, title):
    ev = mapped(packs, DATE + f'type="utm" {line} logid="0204008202" tz="+0000" ' + PAIR)
    assert ev.event["finding_info"] == {"uid": "0204008202", "title": title}


def test_unterminated_quote():
    from hournull.packs.pairs import kv

    assert kv('id=first msg="some text id=second') == dict(id="first", msg="some text id=second")
