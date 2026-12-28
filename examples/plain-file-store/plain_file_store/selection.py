# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Select matching events and retain array positions in projections."""

import operator

from hournull.packs.fields import MISSING, lookup
from hournull.packs.loading import COLUMNS
from hournull.packs.observables import canonical, partial


def get(value, path):
    """Return the value at a dotted path, or None if there is none."""
    item = lookup(value, tuple(path.split(".")))
    return None if item is MISSING else item


def marked(e, path):
    """Return whether the path is a flagged field or lies inside one."""
    return any(path == f or path.startswith(f + ".") for f in e["flagged"])


def names(value, key="", path=""):
    """Yield each field name with its path. A name has 0 in place of every list position.

    Do not look inside unmapped and xattributes, whose keys are arbitrary.
    """
    if key:
        yield key, path
    if key.split(".")[-1] in ("unmapped", "xattributes"):
        return
    if isinstance(value, dict):
        for k, v in value.items():
            yield from names(v, (key + "." + k).lstrip("."), (path + "." + k).lstrip("."))
    if isinstance(value, list):
        for i, v in enumerate(value):
            yield from names(v, key + ".0", f"{path}.{i}")


def cut(value, fields):
    """Return only the requested fields of a value. None fills the list positions left out."""
    if "" in fields:
        return value
    children = {}
    for field in fields:
        key, _, rest = field.partition(".")
        children.setdefault(key, []).append(rest)
    if isinstance(value, dict):
        return {k: cut(value[k], v) for k, v in children.items() if k in value}
    if isinstance(value, list):
        output = []
        for i, item in enumerate(value):
            if str(i) in children:
                output.extend([None] * (i - len(output)))
                output.append(cut(item, children[str(i)]))
        return output
    return None


def key(field, value):
    """Return the value in the form in which the field is stored, or None if it has none."""
    if field not in COLUMNS:
        return value
    normalized = canonical(COLUMNS[field], value)
    if normalized is None and field in ("src_ip", "dst_ip", "file_hash"):
        return partial(COLUMNS[field], value)
    return normalized


def compare(value, f):
    """Return whether a stored value passes the filter. A missing value never does."""
    if value is None:
        return False
    if f.op == "exists":
        return True
    if f.op == "in":
        return value in [key(f.field, x) for x in f.value]
    if f.op in ("contains", "prefix"):
        other = partial(COLUMNS[f.field], f.value)
        return value.startswith(other) if f.op == "prefix" else other in value
    other = key(f.field, f.value)
    if other is None:
        return False
    return getattr(operator, {"gte": "ge", "lte": "le"}.get(f.op, f.op))(value, other)


def matches(e, q):
    """Return whether the event passes every condition of the query."""
    if q.datasets is not None and e["dataset"] not in q.datasets:
        return False
    if q.time_from and e["time"] < q.time_from:
        return False
    if q.time_to and e["time"] > q.time_to:
        return False
    if q.tool == "entity_timeline":
        keys = ("src_ip", "dst_ip") if q.kind == "ip" else (q.kind,)
        return any(e["keys"].get(k) is not None and e["keys"][k] == key(k, q.value) for k in keys)
    return all(compare(e["keys"].get(f.field), f) for f in q.where)
