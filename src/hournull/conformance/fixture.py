# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Synthetic observations on both sides of inclusive microsecond boundaries."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from hournull.config.schema import Scope
from hournull.ocsf import fill, version
from hournull.store.contract import ContextRecord, Row, StoredEvent

ALL = Scope(("*",), ("*",))
DATASETS = ("east", "west")
CLASSES = ("dns_activity", "network_activity", "http_activity", "authentication")
BASE = datetime.now(UTC).replace(microsecond=0)
STEP = timedelta(microseconds=1)
LOW, HIGH = BASE - STEP, BASE + STEP
# Repeat the center instant enough times to overflow the default page.
OFFSETS = (-2, -1, 0, 0, 0, 1, 2)
PROCESSES = ("A", "B%_x", "C", "b%_x", None)
MESSAGE = "sample " + "x" * ALL.shorten_chars + " assistant:"
INDEX = (
    "time",
    "class_uid",
    "activity_id",
    "src_ip",
    "dst_ip",
    "host",
    "domain",
    "user",
    "file_hash",
    "url",
    "process",
    "action",
)


def generate(base: datetime) -> list[tuple[str, StoredEvent]]:
    """Return the test events with their datasets, at times within two microseconds of base.

    The same base always gives the same events and IDs.
    """
    result = []
    for i in range(1000):
        dataset = DATASETS[i // 500]
        name = CLASSES[i % len(CLASSES)]
        instant = base + STEP * OFFSETS[i % len(OFFSETS)]
        # The UUID version and variant bits precede the sequence number.
        uid = UUID(int=(int(base.timestamp()) * 1000 << 80) | (7 << 76) | (2 << 62) | i)
        host = f"node{i % 3}"
        src = f"192.0.2.{i % 3 + 1}"
        dst = ("192.0.2.2", "2001:db8::3", "192.0.2.1")[i % 3]
        event: Row = {
            "time": int(instant.timestamp() * 1000),
            "device": {"hostname": host.upper() + ".", "type_id": 0},
            "message": MESSAGE if i == 0 else f"log{i}",
            "src_endpoint": {"ip": src},
            "dst_endpoint": {"ip": dst},
        }
        obs: dict[str, tuple[str | None, str]] = {
            "host": (host, "device.hostname"),
            "src_ip": (src, "src_endpoint.ip"),
            "dst_ip": (dst, "dst_endpoint.ip"),
        }
        flags = ["message"]
        if i == 0:
            event["unmapped"] = {"f1": {"name": "source label", "value": "sample"}}
            flags.append("unmapped")
        if i % 7 == 0:
            flags.append("device")
        process = PROCESSES[i % len(PROCESSES)]
        if process:
            event["actor"] = {"process": {"name": process, "pid": i + 1}}
            obs["process"] = (process, "actor.process.name")
        domain = f"d{i % 3}.test"
        if name == "dns_activity":
            event["query"] = {"hostname": domain}
            obs["domain"] = (domain, "query.hostname")
        elif name == "authentication":
            user = f"user{i % 3}"
            event["user"] = {"name": user}
            obs["user"] = (user, "user.name")
        elif name == "http_activity":
            url = f"https://{domain}"
            event["http_request"] = {"url": {"url_string": url}}
            obs["url"] = (url, "http_request.url.url_string")
            digest = f"{i % 3 + 10:064x}"
            event["file"] = {
                "name": f"sample{i}",
                "type_id": 0,
                "hashes": [{"algorithm_id": 3, "value": digest}],  # SHA-256
            }
            if i == CLASSES.index("http_activity"):
                event["file"]["xattributes"] = {"source label": "sample"}
                flags.append("file.xattributes")
            obs["file_hash"] = (digest, "file.hashes.0.value")
        fill(
            event,
            class_name=name,
            pack="conformance",
            ocsf_version=version,
            original_time=instant.isoformat(),
        )
        result.append((dataset, StoredEvent(event, instant, tuple(flags), uid, obs)))
    return result


EVENTS = generate(BASE)
CONTEXT = (
    ContextRecord("service", name="db", owner="ops", team="data", hosts=["node0"]),
    ContextRecord("service", name="web", depends_on=["DB"]),
    ContextRecord("asset", host="node0", ip="192.0.2.1", owner="Ops", service="db"),
    ContextRecord("change", service="db", time=LOW, summary="first"),
    ContextRecord("change", service="db", time=HIGH, summary="last"),
)
