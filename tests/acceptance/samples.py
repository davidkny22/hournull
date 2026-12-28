# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Small source records paired with their complete expected events."""

import json
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import rfc8785

from tests.reference import VERSION as VERSION

STAMP = "2025-01-01T00:00:00Z"
LOCAL = "2025-01-01 00:00:00"
MILLIS = 1735689600000


def event(pack, category, cls, activity, *, stamp=STAMP, profiles=(), **fields):
    """Return an OCSF event with its common fields filled in."""
    return dict(
        time=MILLIS,
        category_uid=category,
        class_uid=cls,
        activity_id=activity,
        type_uid=cls * 100 + activity,
        severity_id=0,
        metadata=dict(
            version=VERSION, product=dict(name=pack), original_time=stamp, profiles=list(profiles)
        ),
        **fields,
    )


def dns(host, stamp=STAMP):
    """Return a Suricata DNS record for a host."""
    return json.dumps(
        dict(
            event_type="dns",
            timestamp=stamp,
            dns=dict(type="query", rrname=host),
            src_ip="192.0.2.1",
            dest_ip="192.0.2.2",
        )
    )


SHIPPED = Path(__file__).parents[1] / "packs" / "shipped"


def sample(raw, expected, flags, columns, observed, instant=None):
    """Pair a source record with its event, time, indexed values, their paths and its flags."""
    if instant is None:
        instant = datetime.fromisoformat(expected["metadata"]["original_time"])
        instant = instant.replace(tzinfo=UTC) if instant.tzinfo is None else instant.astimezone(UTC)
    return raw, (expected, instant.replace(tzinfo=None), columns, observed, flags)


def fixture(row):
    """Return the sample for one entry of a file in tests/packs/shipped."""
    if "result" in row:
        raw = {"result": row["result"]}
    elif row["export"]:
        export = row["export"]
        raw = dict(
            result=dict(
                _raw=row["raw"],
                sourcetype=row["sourcetype"],
                _time=export["time"],
                host=export["host"],
                source=export["source"],
            )
        )
    else:
        raw = row["raw"]
    return sample(json.dumps(raw), row["expected"], row["flags"], row["columns"], row["observed"])


def audit_samples():
    """Yield samples of hournull's own audit events."""
    for label, response, params in [
        ("rows", {"rows": [{"host": "web"}]}, {}),
        ("refused", {"code": "refused"}, {}),
        ("error", {"code": "error"}, {}),
        ("unicode", {"rows": []}, {"user": "Jos\u00e9"}),
        ("planted", {"rows": [{"message": "tag"}]}, {}),
    ]:
        body = json.dumps(response).encode()
        data = dict(
            rows=len(response.get("rows", [])),
            bytes=len(body),
            truncated=False,
            result_sha256=sha256(body).hexdigest(),
        )
        if label == "planted":
            data["planted"] = ["question"]
        record = event(
            "hournull",
            6,
            6003,
            2,
            stamp=str(MILLIS),
            profiles=["record_integrity"],
            actor=dict(application=dict(name="client")),
            src_endpoint=dict(ip="127.0.0.1"),
            api=dict(
                operation="search_events",
                request=dict(uid=label, data=json.dumps(params)),
                response=dict(data=data),
            ),
            attestation_list=[dict(chain_uid=label)],
            status_id=2 if "code" in response else 1,
        )
        if "code" in response:
            record["status_detail"] = response["code"]
        record["attestation_list"][0]["fingerprint"] = dict(
            algorithm_id=3, value=sha256(rfc8785.dumps(record)).hexdigest()
        )
        yield sample(
            json.dumps(record),
            record,
            ["api.request.data", "actor.application.name", "api.response.data"],
            {"action": "search_events"},
            {"action": "api.operation"},
            datetime.fromisoformat(STAMP),
        )


def native_iis():
    """Yield samples of IIS records with their header line."""
    header = (
        "#Fields: date time cs-method cs-host cs-uri-stem cs-uri-query s-port "
        "cs-username cs(User-Agent) cs(Referer) c-ip\n"
    )
    for scheme, port, query in [("https", 443, "x=1"), ("https", 443, "-"), ("http", 80, "y=2")]:
        raw = header + f"{LOCAL} GET Web.test:8080 /a {query} {port} LAB\\Sam browser ref 192.0.2.1"
        url = f"{scheme}://Web.test:8080/a"
        if query != "-":
            url += "?" + query
        target = dict(hostname="Web.test", port=8080, path="/a", url_string=url)
        if query != "-":
            target["query_string"] = query
        expected = event(
            "iis",
            4,
            4002,
            3,
            stamp=LOCAL,
            profiles=["host"],
            src_endpoint=dict(ip="192.0.2.1"),
            dst_endpoint=dict(hostname="Web.test", port=port),
            actor=dict(user=dict(name="Sam", domain="LAB")),
            http_request=dict(http_method="GET", url=target, user_agent="browser", referrer="ref"),
        )
        yield sample(
            raw,
            expected,
            [
                "http_request.user_agent",
                "http_request.url",
                "http_request.referrer",
                "http_request.http_method",
                "actor.user",
                "dst_endpoint.hostname",
                "unmapped",
            ],
            dict(src_ip="192.0.2.1", user="sam", domain="web.test", url=url, action="GET"),
            dict(
                src_ip="src_endpoint.ip",
                user="actor.user.name",
                domain="http_request.url.hostname",
                url="http_request.url.url_string",
                action="http_request.http_method",
            ),
        )


def alerts():
    """Yield samples of Wazuh alerts that hold different fields."""
    for data in [
        dict(srcip="192.0.2.1", dstip="192.0.2.2", srcuser="Sam"),
        dict(dstuser="Pat"),
        dict(url="/file"),
        dict(srcuser="Lee", dstuser="Kim"),
        {},
    ]:
        raw = dict(
            timestamp=STAMP,
            rule=dict(id="12", description="Rule"),
            agent=dict(name="web"),
            data=data,
        )
        expected = event(
            "wazuh-alerts",
            2,
            2004,
            1,
            finding_info=dict(uid="12", title="Rule"),
            device=dict(type_id=0, name="web", hostname="web"),
        )
        evidence = {}
        cols = dict(action="Rule", host="web")
        paths = dict(action="finding_info.title", host="device.hostname")
        for side in ("src", "dst"):
            if side + "ip" in data:
                cols[side + "_ip"] = data[side + "ip"]
                paths[side + "_ip"] = f"evidences.0.{side}_endpoint.ip"
                evidence[side + "_endpoint"] = dict(ip=data[side + "ip"])
        if "srcuser" in data:
            evidence["actor"] = dict(user=dict(name=data["srcuser"]))
            cols["user"] = data["srcuser"].lower()
            paths["user"] = "evidences.0.actor.user.name"
        if "dstuser" in data:
            evidence["user"] = dict(name=data["dstuser"])
            cols.setdefault("user", data["dstuser"].lower())
            paths.setdefault("user", "evidences.0.user.name")
        if "url" in data:
            evidence["url"] = dict(url_string="/file")
            cols["url"] = "/file"
            paths["url"] = "evidences.0.url.url_string"
        if evidence:
            expected["evidences"] = [evidence]
        else:
            expected["unmapped"] = dict(f1=dict(name="data", value="{}"))
        yield sample(
            json.dumps(raw),
            expected,
            [
                "raw_data",
                "evidences.0.url",
                "evidences.0.actor.user",
                "evidences.0.user",
                "metadata.log_source",
                "finding_info.title",
                "finding_info.types",
                "device.name",
                "device.hostname",
                "unmapped",
            ],
            cols,
            paths,
        )


def sysmon_dns():
    """Return a sample of a Sysmon DNS event."""
    raw = (
        f'<Event><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>22</EventID>'
        f'<TimeCreated SystemTime="{STAMP}"/><Computer>web</Computer></System>'
        '<EventData><Data Name="QueryName">Site.example.</Data></EventData></Event>'
    )
    expected = event(
        "sysmon",
        4,
        4003,
        1,
        profiles=["host"],
        device=dict(type_id=0, name="web", hostname="web"),
        src_endpoint=dict(hostname="web"),
        query=dict(hostname="Site.example."),
    )
    expected["metadata"].update(log_provider="Microsoft-Windows-Sysmon", event_code="22")
    return sample(
        raw,
        expected,
        [
            "query.hostname",
            "metadata.log_provider",
            "device.name",
            "device.hostname",
            "src_endpoint.hostname",
            "unmapped",
        ],
        dict(host="web", action="22", domain="site.example"),
        dict(host="device.hostname", action="metadata.event_code", domain="query.hostname"),
    )


def registry():
    """Yield samples of Windows registry records: successful, denied and of an unknown type."""
    for stem in ("1", "7"):
        row = json.loads((SHIPPED / "hosts" / f"windows-registry-{stem}.json").read_bytes())
        yield fixture(row)
        row = json.loads((SHIPPED / "hosts" / f"windows-registry-{stem}.json").read_bytes())
        row["raw"] = row["raw"].replace(
            "(0)The operation completed successfully.", "(5)Access is denied."
        )
        row["expected"].update(status_id=2, status_detail="(5)Access is denied.")
        yield fixture(row)
    raw = dict(
        result=dict(
            _raw="registry_type=RenameKey", sourcetype="WinRegistry", host="web", _time=STAMP
        )
    )
    expected = event(
        "windows-registry",
        0,
        0,
        0,
        stamp="2025-01-01T00:00:00+00:00",
        profiles=["host"],
        device=dict(name="web", hostname="web", type_id=0),
    )
    expected["metadata"]["event_code"] = "RenameKey"
    yield sample(
        json.dumps(raw),
        expected,
        [
            "actor.process.path",
            "metadata.event_code",
            "device.name",
            "device.hostname",
            "unmapped",
        ],
        dict(action="RenameKey", host="web"),
        dict(action="metadata.event_code", host="device.hostname"),
    )


def examples():
    """Yield the name of a mapping pack with each of its samples."""
    for f in sorted(SHIPPED.glob("*.json")):
        rows = json.loads(f.read_bytes())
        if f.stem == "iis":
            rows = rows[:2]
        for row in rows:
            yield f.stem, fixture(row)
    for f in sorted((SHIPPED / "hosts").glob("*.json")):
        if f.stem.startswith("windows-registry") or f.stem == "sysmon-85050":
            continue
        row = json.loads(f.read_bytes())
        yield row["expected"]["metadata"]["product"]["name"], fixture(row)
    yield "sysmon", sysmon_dns()
    for name, cases in [
        ("iis", native_iis()),
        ("windows-registry", registry()),
        ("ocsf-passthrough", audit_samples()),
        ("wazuh-alerts", alerts()),
    ]:
        for case in cases:
            yield name, case
