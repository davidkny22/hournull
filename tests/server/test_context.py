# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare context names through the served tool."""

from datetime import UTC, datetime

from hournull.store import DuckDBBackend
from hournull.store.contract import ContextRecord
from tests.acceptance.agent import agent, call, config

from .connections import run


def test_context_names_ignore_case(tmp_path):
    path = config(tmp_path)
    DuckDBBackend(tmp_path / "hournull-data").replace_context(
        "logs",
        [
            ContextRecord("service", name="DNS", owner="Owner One", team="Ops"),
            ContextRecord("service", name="Web", depends_on=["dNs"]),
            ContextRecord("asset", host="HostA", ip="2001:DB8::A", owner="OWNER ONE"),
            ContextRecord(
                "change", service="dNS", time=datetime(2000, 1, 1, tzinfo=UTC), summary="Deploy"
            ),
        ],
    )

    async def exercise():
        async with agent(path, "scope") as client:
            for key in ("dns", "DnS", "DNS"):
                service = await call(client, "lookup_context", kind="service", key=key)
                assert len(service["rows"]) == 1
                row = service["rows"][0]
                assert row["name"]["$untrusted"]["value"] == "DNS"
                assert row["depended_on_by"] == {"$untrusted": {"value": '["Web"]'}}
                change = await call(client, "lookup_context", kind="change", key=key)
                assert [r["summary"]["$untrusted"]["value"] for r in change["rows"]] == ["Deploy"]
            for key in ("hosta", "HOSTA", "2001:db8::a"):
                asset = await call(client, "lookup_context", kind="asset", key=key)
                assert [r["host"]["$untrusted"]["value"] for r in asset["rows"]] == ["HostA"]
            for key, kinds in (
                ("owner one", {"asset", "service"}),
                ("OwNeR OnE", {"asset", "service"}),
                ("OPS", {"service"}),
                ("ops", {"service"}),
            ):
                owners = await call(client, "lookup_context", kind="owner", key=key)
                assert {r["kind"]["$untrusted"]["value"] for r in owners["rows"]} == kinds

    run(exercise())


def test_asset_by_part_of_its_name(tmp_path):
    path = config(tmp_path)
    hosts = ["FIN-07.corp.example", "web-1.a.example", "web-1.b.example", "db-1", "10.0.0.7", "123"]
    DuckDBBackend(tmp_path / "hournull-data").replace_context(
        "logs", [ContextRecord("asset", host=host, owner="Owner") for host in hosts]
    )

    async def exercise():
        async with agent(path, "scope") as client:
            for key, found in {
                "fin-07": hosts[:1],
                "Fin-07.Corp.Example": hosts[:1],
                "web-1": hosts[1:3],
                "web-1.b.example": hosts[2:3],
                "web-1.c.example": [],
                "db-1.corp.example": hosts[3:4],
                "10.0.0.7": hosts[4:5],
                "123.corp.example": hosts[5:],
                "10": [],
                "fin": [],
            }.items():
                asset = await call(client, "lookup_context", kind="asset", key=key)
                assert [r["host"]["$untrusted"]["value"] for r in asset["rows"]] == found, key

    run(exercise())


def test_context_pages(tmp_path):
    cap = 1024
    path = config(tmp_path, f"max_bytes={cap}\nmax_rows=2")
    services = [
        ContextRecord("service", name=name, owner="ops", hosts=hosts)
        # Leave room for c alone but not for the next record on the same page.
        for name, hosts in (("a", []), ("b", ["x" * cap]), ("c", ["x" * (cap // 3)]), ("d", []))
    ]
    DuckDBBackend(tmp_path / "hournull-data").replace_context("logs", services)

    async def exercise():
        async with agent(path, "scope") as client:

            async def page(**args):
                return await call(
                    client, "lookup_context", cap=cap, kind="owner", key="ops", **args
                )

            first = await page()
            assert first["truncated"] and first["next_offset"] == 1
            assert first["rows"][0]["hosts"] == []
            assert first["rows"][0]["name"]["$untrusted"]["value"] == "a"
            assert await page(offset=1) == {
                "rows": [],
                "truncated": True,
                "reason": "row exceeds byte budget",
                "next_offset": 2,
            }
            for offset, name in ((2, "c"), (3, "d")):
                body = await page(offset=offset)
                (row,) = body["rows"]
                assert row["name"]["$untrusted"]["value"] == name
                assert body["next_offset"] == (3 if offset == 2 else None)
                assert body["truncated"] == (offset == 2)
            # A record offset may exceed the range of a database integer.
            for end in (4, 2**31 - 1, 2**63 - 1, 2**128):
                assert await page(offset=end) == {
                    "rows": [],
                    "truncated": False,
                    "next_offset": None,
                }

    run(exercise())


def test_asset_by_any_form_of_its_address(tmp_path):
    path = config(tmp_path)
    assets = {
        "six": "2001:DB8:0::1",
        "mapped": "::ffff:10.0.0.7",
        "four": "10.0.0.9",
        "range": "10.0.0.0/24",
        "zone": "fe80::1%eth0",
    }
    DuckDBBackend(tmp_path / "hournull-data").replace_context(
        "logs",
        [
            *(ContextRecord("asset", host=host, ip=ip) for host, ip in assets.items()),
            ContextRecord("asset", host="none"),
            ContextRecord("asset", host="2001:DB8:0::5"),
        ],
    )

    async def exercise():
        async with agent(path, "scope") as client:
            for key, found in {
                "2001:db8::1": ["six"],
                "2001:0db8:0000:0000:0000:0000:0000:0001": ["six"],
                "2001:DB8:0::1": ["six"],
                "2001:db8::2": [],
                "2001:db8::5": ["2001:DB8:0::5"],
                "10.0.0.7": ["mapped"],
                "::ffff:10.0.0.9": ["four"],
                "nosuch": [],
                "10.0.0.0/24": ["range"],
                "10.0.0.0": [],
            }.items():
                asset = await call(client, "lookup_context", kind="asset", key=key)
                assert [r["host"]["$untrusted"]["value"] for r in asset["rows"]] == found, key

    run(exercise())
