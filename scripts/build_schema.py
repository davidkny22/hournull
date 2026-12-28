# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Extract validation rules and activity captions from an OCSF schema export."""

import json
import sys
from pathlib import Path


def extract(schema):
    types = schema["dictionary"]["types"]["attributes"]

    def attribute(a):
        kind = a["type"]
        base = types.get(kind, {}).get("type", kind)
        result = {"type": kind}
        if a["requirement"] == "required":
            result["required"] = True
        for key in ("object_type", "profiles", "is_array"):
            if a.get(key):
                result[key] = a[key]
        if base in ("integer_t", "long_t") and "enum" in a:
            result["enum"] = sorted(map(int, a["enum"]))
        return result

    def definition(item):
        return {
            "attributes": {k: attribute(a) for k, a in item["attributes"].items()},
            "constraints": item.get("constraints", {}),
        }

    classes = {}
    for item in schema["classes"].values():
        activities = item["attributes"]["activity_id"]["enum"]
        classes[item["name"]] = {
            **definition(item),
            "uid": item["uid"],
            "category_uid": item["category_uid"],
            "activities": {v["caption"]: int(k) for k, v in activities.items()},
        }
    return {
        "version": schema["version"],
        "profiles": sorted(schema["profiles"]),
        "classes": classes,
        "objects": {k: definition(v) for k, v in schema["objects"].items()},
        "types": {
            k: {n: v[n] for n in ("type", "range", "max_len", "regex") if n in v}
            for k, v in types.items()
        },
    }


if __name__ == "__main__":
    source = json.loads(Path(sys.argv[1]).read_bytes())
    target = Path(__file__).resolve().parents[1] / "src/hournull/ocsf/schema.json"
    target.write_bytes(json.dumps(extract(source), sort_keys=True, separators=(",", ":")).encode())
