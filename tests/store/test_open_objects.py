# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

import json
from dataclasses import replace

from hournull.store.contract import TypedQuery

from .test_store import ALL, event, put, store  # noqa: F401


def test_summary_and_projection(store):  # noqa: F811
    item = event()
    path = "evidences.0.file.xattributes"
    obj = {"private key": "value", "other": 1}
    item = replace(item, event={**item.event, "evidences": [{"file": {"xattributes": obj}}]})
    put(store, item)
    reader = store.open_readonly()
    fields = reader.schema(ALL).fields["dns_activity"]
    assert fields[path] and not any(k.startswith(path + ".") for k in fields)
    read = TypedQuery("read_untrusted", event_id=item.hz_event_id, field=path)
    assert json.loads(reader.run(read, ALL).rows[0]["value"]) == obj
    result = reader.run(TypedQuery("search_events", fields=(path + ".private key",)), ALL)
    assert result.flagged == [{"event." + path}]
    assert result.rows[0]["event"]["evidences"][0]["file"]["xattributes"] == {
        "private key": "value"
    }
