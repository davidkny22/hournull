# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Track source fields and indexed paths for structured converters."""

from typing import Any

from hournull.intake import ExportInfo

from .fields import MISSING, Fields, put, text
from .model import ConvertedEvent, Data
from .observables import observe
from .times import parse_time
from .transforms import short_host


class RecordMap:
    """Build one event from the fields of a record. When flat is true, a dot is part of a name."""

    def __init__(self, data: Data, export: ExportInfo | None, *, flat: bool = False):
        self.fields = Fields(data, export, flat)
        self.result = ConvertedEvent({}, "", None, "base_event")
        self.columns: dict[str, str] = {}
        self.flags: list[str] = []
        self.json_flags: list[str] = []

    def get(self, name: str) -> Any:
        """Return a source field, or None when it is missing."""
        value = self.fields.get(name)
        return None if value is MISSING else value

    def set(
        self,
        path: str,
        value: Any,
        source: str = "",
        *,
        column: str = "",
        flag: bool = False,
        json_value: bool = False,
    ) -> None:
        """Set an attribute, unless the value is None, and mark its source field as read.

        column names the index column to fill. flag marks the value as untrusted. json_value stores
        an object or a list as JSON text and marks text as untrusted.
        """
        if value is None:
            return
        if source:
            self.fields.get(source, consume=True)
        if json_value:
            if isinstance(value, (dict, list)):
                value = text(value)
            if isinstance(value, str) and not flag:
                self.json_flags.append(path)
        put(self.result.event, path, value)
        self.result.sources[path] = source or path
        if column:
            self.columns[column] = path
        if flag:
            self.flags.append(path)

    def copy(
        self,
        path: str,
        source: str,
        *,
        column: str = "",
        flag: bool = False,
        json_value: bool = False,
    ) -> None:
        """Copy a source field to an attribute, with the same options as set."""
        self.set(path, self.get(source), source, column=column, flag=flag, json_value=json_value)

    def time(self, source: str) -> None:
        """Set the event time from an ISO 8601 field, or reject the event."""
        value = self.fields.get(source, consume=True)
        self.result.sources["time"] = source
        if isinstance(value, str):
            self.result.original_time = value
            try:
                self.result.instant = parse_time(value, ("iso8601", None))
                return
            except ValueError:
                pass
        self.result.rejection = (
            "The event time is missing or invalid. Check time in the pack's map, or instant in "
            "its converter."
        )

    def host(self, source: str) -> None:
        """Set the device from a host name and index its short form."""
        name = self.get(source)
        if not isinstance(name, str) or not name:
            return
        self.set("device.type_id", 0)
        self.set("device.name", name, source)
        self.set("device.hostname", short_host(name), source, column="host")

    def finish(self) -> ConvertedEvent:
        """Add the unread fields, flags and index columns, and return the event."""
        rest = self.fields.unmapped()
        if rest:
            self.result.event["unmapped"] = rest
        self.result.flagged = tuple(dict.fromkeys([*self.flags, *self.json_flags, "unmapped"]))
        observe(self.result, self.columns)
        return self.result
