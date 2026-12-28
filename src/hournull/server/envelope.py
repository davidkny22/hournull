# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Put flagged text in $untrusted wrappers.

An object whose keys come from the log becomes JSON text inside its wrapper.
"""

import json
from typing import Any

from hournull.config.schema import Scope
from hournull.ocsf import get_class
from hournull.ocsf.schema import Definition, objects
from hournull.store.contract import Markers, Row, TypedQuery
from hournull.store.open_fields import DEFINITIONS, OPAQUE

from .annotation import matches
from .budget import check


def envelope(
    text: str, scope: Scope, *, url: bool | None, shorten: bool = True, user_agent: bool = False
) -> Row:
    """Return text in a $untrusted wrapper, cut and marked as the scope requires.

    `url` says whether the field holds a URL, or is None if that is unknown.
    """
    check()
    warn = scope.annotate and matches(text, scope.annotate_rules, url, user_agent=user_agent)
    shown = text[: scope.shorten_chars] if shorten and scope.shorten else text
    data: Row = {"value": shown}
    if len(shown) < len(text):
        data.update(chars=len(text), shortened=True)
    if warn:
        data["annotation"] = "text addressed to an AI assistant"
    return {"$untrusted": data}


def wrap(row: Row, flags: Markers, q: TypedQuery | None, scope: Scope) -> tuple[Row, bool]:
    """Return a row with its flagged text wrapped, and whether anything was wrapped.

    `flags` holds dotted paths into the row. Without the scope's envelope, return the row unchanged.
    """
    if not scope.envelope or not flags:
        return row, False
    wrapped = False
    tool = q.tool if q else None
    shorten = tool not in ("lookup_context", "read_untrusted")
    event = row.get("event", {})
    uid = event.get("class_uid") if isinstance(event, dict) else None
    schema = get_class(uid) if isinstance(uid, int) else None

    def visit(value: Any, path: str, marked: bool, node: Definition | None, url: bool) -> Any:
        nonlocal wrapped
        check()
        marked = marked or path in flags
        if marked and isinstance(value, dict | list) and path.split(".")[-1] in OPAQUE:
            value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        if tool == "lookup_context" and marked and isinstance(value, list) and value:
            value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            url = True
        if isinstance(value, list):
            return [visit(child, f"{path}.{i}", marked, node, url) for i, child in enumerate(value)]
        if isinstance(value, dict):
            if marked and (node is None or not value.keys() <= node.attributes.keys()):
                value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            else:
                out = {}
                for key, child in value.items():
                    attr = node.attributes.get(key) if node else None
                    nested = (
                        objects[attr.object_type]
                        if attr and attr.object_type
                        else PROJECTED.get(key)
                        if node is None
                        else None
                    )
                    out[key] = visit(
                        child,
                        f"{path}.{key}",
                        marked,
                        nested,
                        key in OPAQUE or key in URL_FIELDS,
                    )
                return out
        if marked and isinstance(value, str):
            wrapped = True
            source = field if path == "value" else path
            return envelope(
                value,
                scope,
                url=url,
                shorten=shorten,
                user_agent=source.split(".")[-1] == "user_agent",
            )
        return value

    field = q.field if q else ""
    result = {
        key: visit(
            value,
            key,
            False,
            schema if key == "event" else None,
            key == "value"
            and (field.split(".")[-1] in URL_FIELDS or not OPAQUE.isdisjoint(field.split("."))),
        )
        for key, value in row.items()
    }
    return result, wrapped


# A projection or a slice can omit the class identifier.
PROJECTED = {
    key: objects[attr.object_type]
    for node in DEFINITIONS
    if node
    for key, attr in node.attributes.items()
    if attr.object_type
}
URL_FIELDS = {"url", "referrer"} | {
    key
    for node in DEFINITIONS
    if node
    for key, attr in node.attributes.items()
    if attr.type == "url_t"
}
