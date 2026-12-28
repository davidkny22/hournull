# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Complete the classification and provenance of a mapped event."""

from typing import Any

from .schema import Definition, get_class, objects


def _collect(node: Definition, data: dict[str, Any], found: set[str]) -> None:
    for key, value in data.items():
        field = node.attributes.get(key)
        if field is None or value is None:
            continue
        if field.profiles:
            found.update(field.profiles)
        if field.object_type and field.object_type != "object":
            child = objects[field.object_type]
            if isinstance(value, dict):
                _collect(child, value, found)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        _collect(child, item, found)


def _put(data: dict[str, Any], key: str, value: object) -> None:
    if data.get(key) is None:
        data[key] = value


def fill(
    event: dict[str, Any],
    *,
    class_name: str,
    pack: str,
    ocsf_version: str,
    original_time: str,
    activity: str | None = None,
) -> None:
    """Fill the missing class, activity, severity and metadata values of an event, in place.

    Raise KeyError when the class or the activity caption is unknown.
    """
    cls = get_class(class_name)
    if cls is None:
        raise KeyError("The class is unknown.")
    if event.get("activity_id") is None:
        event["activity_id"] = 0 if activity is None else cls.activity_id(activity)
    _put(event, "class_uid", cls.uid)
    _put(event, "category_uid", cls.category_uid)
    if type(event["activity_id"]) is int:
        _put(event, "type_uid", cls.uid * 100 + event["activity_id"])
    _put(event, "severity_id", 0)
    _put(event, "metadata", {})
    metadata = event["metadata"]
    if isinstance(metadata, dict):
        _put(metadata, "version", ocsf_version)
        _put(metadata, "original_time", original_time)
        _put(metadata, "product", {})
        if isinstance(metadata["product"], dict):
            _put(metadata["product"], "name", pack)
        if metadata.get("profiles") is None:
            found: set[str] = set()
            _collect(cls, event, found)
            metadata["profiles"] = sorted(found)
