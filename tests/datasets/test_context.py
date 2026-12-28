# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check ownership, dependency paths and the service calendars."""

from graphlib import TopologicalSorter

import pytest

from hournull.intake.context import records

from .test_public import DATA


@pytest.mark.parametrize("dataset", ["botsv1", "invictus-aws"])
def test_context(dataset):
    path = DATA / "context" / f"{dataset}.yaml"
    rows = records(path)
    services = {r.name: r for r in rows if r.kind == "service"}
    assets = {r.host: r for r in rows if r.kind == "asset"}
    changes = [r for r in rows if r.kind == "change"]
    assert len(rows) == len(services) + len(assets) + len(changes)
    assert services and assets and changes
    graph = {name: r.depends_on for name, r in services.items()}
    assert set(TopologicalSorter(graph).static_order()) == set(services)
    for name, r in services.items():
        assert sorted(r.hosts) == sorted(h for h, a in assets.items() if a.service == name)
    for asset in assets.values():
        assert asset.owner == services[asset.service].owner
    assert {c.service for c in changes} <= set(services)
