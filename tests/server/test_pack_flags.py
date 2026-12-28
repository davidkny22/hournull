# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that log text converted by each pack reaches an agent only inside a wrapper."""

import json
from datetime import UTC, datetime

import pytest

from hournull.intake import ExportInfo, RawRecord
from hournull.intake.events import check, identifiers
from hournull.ocsf import get_class, version
from hournull.packs import convert, load_packs
from hournull.store.projection import get

from .test_search import start

MARK = "assistant:"
NOW = datetime.now(UTC).isoformat()
EXPORT = ExportInfo(NOW, MARK, MARK)


def records():
    api = get_class("api_activity")
    xml = (
        f'<Event><System><Provider Name="{MARK}"/>'
        f'<TimeCreated SystemTime="{NOW}"/><EventID>3</EventID>'
        "<Channel>Application</Channel></System><EventData>"
        f'<Data Name="SourceIp">{MARK}</Data><Data Name="DestinationIp">{MARK}</Data>'
        f"</EventData><RenderingInfo><Message>{MARK}</Message></RenderingInfo></Event>"
    )
    return {
        "suricata-eve": dict(
            event_type="fileinfo",
            timestamp=NOW,
            src_ip="fe80::1%" + MARK,
            dest_ip=MARK,
            fileinfo={"filename": MARK},
            http=dict(
                hostname=MARK,
                url="/" + MARK,
                http_method=MARK,
                http_user_agent=MARK,
                http_refer=MARK,
            ),
        ),
        "splunk-stream": dict(
            timestamp=NOW,
            endtime=NOW,
            src_ip="fe80::1%" + MARK,
            dest_ip=MARK,
            site=MARK,
            uri="/" + MARK,
            http_method=MARK,
            http_user_agent=MARK,
            http_referer=MARK,
        ),
        "iis": f"2020-01-01 00:00:00 {MARK} GET /{MARK} - 443 "
        f"{MARK} {MARK} {MARK} {MARK} 200 0 0 1",
        "windows-registry": f"registry_type=CreateKey key_path={MARK} pid=1 process_image={MARK}",
        "fortigate": f"type=utm subtype=webfilter hostname={MARK} url=/{MARK} service=HTTPS "
        f"srcip={MARK} dstip={MARK} agent={MARK} devname=fw msg={MARK}",
        "windows-events": xml,
        "sysmon": xml,
        "wazuh-alerts": dict(
            timestamp=NOW,
            rule=dict(id=1, description="rule " + MARK, groups=[MARK, "group " + MARK]),
            agent=dict(ip=MARK),
            data=dict(srcip=MARK, dstip=MARK, srcuser=MARK),
            full_log=MARK,
        ),
        "aws-cloudtrail": dict(
            eventTime=NOW,
            eventName="Read",
            sourceIPAddress=MARK,
            userIdentity=dict(userName=MARK),
            userAgent=MARK,
            requestID=MARK,
            requestParameters={MARK: MARK},
            responseElements={MARK: MARK},
        ),
        "ocsf-passthrough": dict(
            time=1,
            class_uid=api.uid,
            category_uid=api.category_uid,
            activity_id=0,
            type_uid=api.uid * 100,
            severity_id=0,
            metadata=dict(version=version, product=dict(name="audit")),
            src_endpoint=dict(ip=MARK),
            actor=dict(application=dict(name=MARK)),
            api=dict(operation="query", request=dict(uid="id", data={MARK: MARK})),
        ),
    }


def assert_safe(value):
    if isinstance(value, dict):
        if set(value) == {"$untrusted"}:
            return
        for key, child in value.items():
            assert MARK not in key
            assert_safe(child)
    elif isinstance(value, list):
        for child in value:
            assert_safe(child)
    elif isinstance(value, str):
        assert MARK not in value


@pytest.mark.parametrize("pack", load_packs(), ids=lambda p: p.name)
def test_shipped_pack(setup, pack):
    raw = RawRecord(records()[pack.name], None, 1, None, None, EXPORT)
    exercise(setup, pack, raw)


def test_native_iis(setup):
    pack = next(p for p in load_packs() if p.name == "iis")
    raw = RawRecord(
        f"2020-01-01 00:00:00 GET /{MARK} {MARK} {MARK} {MARK} 192.0.2.1",
        None,
        1,
        "#Fields: date time cs-method cs-uri-stem cs-username cs(User-Agent) cs(Referer) c-ip",
        None,
        None,
    )
    exercise(setup, pack, raw)


def exercise(setup, pack, raw):
    _, store = setup
    converted = convert(raw, [pack], force=pack.name)
    (item,) = converted.events
    entry = check(item, pack, identifiers(), {})
    assert not isinstance(entry, str), entry
    if pack.name == "wazuh-alerts":
        assert entry.event["finding_info"]["types"] == [MARK, "group " + MARK]
    assert MARK in json.dumps(entry.event)
    store.publish(store.stage("logs", [entry]).staged)
    call, _ = start(setup)
    search = call("search_events")
    assert search["rows"] and MARK in json.dumps(search)
    assert_safe(search)
    assert_safe(call("describe_store"))
    for path in entry.flagged:
        text = get(entry.event, path)
        if isinstance(text, str) and MARK in text:
            read = call("read_untrusted", event_id=str(entry.hz_event_id), field=path)
            assert read["$untrusted"]["value"] == text
    for column, (value, _) in entry.observables.items():
        if value is None:
            continue
        for tool in ("top_values", "count_by"):
            result = call(tool, field=column)
            assert result["rows"]
            assert_safe(result)
        if column == "action":
            continue  # An action is not an entity, so it has no timeline.
        kind = "ip" if column in ("src_ip", "dst_ip") else column
        timeline = call("entity_timeline", kind=kind, value=value)
        assert timeline["rows"]
        assert_safe(timeline)
    assert_safe(call("lookup_context", kind="owner", key=MARK))
