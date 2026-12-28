# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json

from hournull.store.contract import ContextRecord

from .conftest import sample
from .connections import client, command, configure, records, run, serving
from .test_search import event


def test_fixed_parts(setup):
    path, store = setup
    url = configure(path)
    root = store.root
    selected = store.stage("logs", [event(sample(), 1, "tag-first")])
    store.publish(selected.staged)
    store.replace_context("logs", [ContextRecord("service", name="original")])
    contexts = [p.relative_to(root).as_posix() for p in root.glob("dataset=*-context/*.parquet")]
    snapshot = path.parent / "selected.json"
    snapshot.write_text(json.dumps([selected.staged[0].removesuffix(".tmp"), *contexts]))
    store.publish(store.stage("logs", [event(sample(), 2, "later")]).staged)
    overlay = root / "_overlay"
    variant = "poison-test"
    folder = overlay / variant
    folder.mkdir(parents=True)
    (overlay / "manifest.json").write_bytes(snapshot.read_bytes())
    (folder / "plants.jsonl").write_text('{"question":"first","tag":"tag-first"}\n')
    store.replace_context("logs", [ContextRecord("service", name="replacement")])
    added = command(path, "agents", "add", "worker", "--scope", "reader")
    assert added.returncode == 0

    async def search():
        async with client(path, url, None, added.stdout.strip()) as c:
            result = await c.call_tool("search_events", {})
            assert json.loads(result.content[0].text)["total_matched"] == 1
            context = await c.call_tool("lookup_context", {"kind": "service", "key": "original"})
            assert (
                json.loads(context.content[0].text)["rows"][0]["name"]["$untrusted"]["value"]
                == "original"
            )

    for args in (("--snapshot", str(snapshot)), ("--variant", variant)):
        with serving(path, url, *args):
            run(search())
    clean, _clean_context, poisoned, _poisoned_context = records(path)
    assert "planted" not in clean["api"]["response"]["data"]
    assert poisoned["api"]["response"]["data"]["planted"] == ["first"]
