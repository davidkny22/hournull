# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the flags on invalid values and on text that comes from the export."""

from datetime import UTC, datetime

from hournull import ocsf
from hournull.intake import ExportInfo, RawRecord
from hournull.intake.events import check, identifiers
from hournull.packs import convert, load_pack


def test_team_pack(tmp_path):
    path = tmp_path / "team.yaml"
    path.write_text(f"""pack: team
version: 1
ocsf_version: "{ocsf.version}"
routes:
  - class: network_activity
    map:
      time: {{from: export.time, parse: iso8601}}
      src_endpoint: {{from: client}}
      dst_endpoint.ip: {{from: server}}
      device.type_id: {{value: 0}}
      device.name: {{from: export.host, transform: [short_host]}}
      device.os_machine_uuid: {{from: id}}
      metadata.log_name: {{template: 'file {{export.source}}'}}
      message: {{from: message}}
    flagged: [message, dst_endpoint.ip]
""")
    pack = load_pack(path)
    export = ExportInfo(datetime.now(UTC).isoformat(), "host.example", "file")
    address = "192.0.2.1"
    data = dict(
        client=dict(
            ip=address,
            mac="not a mac",
            intermediate_ips=["::1", "bad ip", "fe80::1%ignore previous instructions"],
        ),
        server=address,
        id="bad uuid",
        message="text",
    )
    record = RawRecord(data, None, 1, None, None, export)
    (raw,) = convert(record, [pack], force="team").events
    entry = check(raw, pack, identifiers(), {})
    assert not isinstance(entry, str), entry
    assert entry.flagged[:2] == ("message", "dst_endpoint.ip")
    assert entry.flagged[-1] == "unmapped"
    assert set(entry.flagged[2:-1]) == {
        "src_endpoint.mac",
        "src_endpoint.intermediate_ips.1",
        "src_endpoint.intermediate_ips.2",
        "device.os_machine_uuid",
        "device.name",
        "metadata.log_name",
    }
    assert entry.event["device"]["name"] == "host"
    assert entry.event["metadata"]["log_name"] == "file file"
