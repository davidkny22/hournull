# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read Windows identifiers, qualified account names and export metadata."""

import tomllib
from pathlib import Path

from hournull.ocsf.schema import objects
from hournull.ocsf.validation import scalar_error

from .record_map import RecordMap

with Path(__file__).with_name("windows.toml").open("rb") as stream:
    WINDOWS = tomllib.load(stream)

_EMPTY = {
    "",
    "-",
    "N/A",
    "NULL SID",
    "S-1-0-0",
    "00000000-0000-0000-0000-000000000000",
    "{00000000-0000-0000-0000-000000000000}",
}


class Windows(RecordMap):
    """Build one event from Windows fields. Placeholders such as a hyphen count as missing."""

    def get(self, name: str) -> str | None:
        """Return a text field, or None when it is missing or holds a placeholder."""
        value = super().get(name)
        return value if isinstance(value, str) and value not in _EMPTY else None

    def address_present(self, source: str) -> bool:
        """Return whether the field passes the OCSF address type and length checks."""
        value = self.get(source)
        return value is not None and not scalar_error(
            objects["network_endpoint"].attributes["ip"], value
        )

    def integer(self, source: str) -> int | None:
        """Return a decimal or 0x number as an integer, or None when the field holds none."""
        value = self.get(source)
        if value is None:
            return None
        try:
            return int(value, 16 if value.lower().startswith("0x") else 10)
        except ValueError:
            return None

    def number(self, path: str, source: str) -> None:
        """Set an attribute from an integer field. Mark a value that is no integer as failed."""
        value = self.integer(source)
        if value is not None:
            self.set(path, value, source)
        elif self.get(source) is not None:
            self.copy(path, source)
            self.result.failed.add(path)

    def account(
        self,
        path: str,
        source: str,
        domain: str = "",
        uid: str = "",
        *,
        index: bool = True,
        ticket: bool = False,
    ) -> None:
        """Set a user from an account name, and its domain when the name or another field gives one.

        index fills the index column user. ticket also splits a name such as bob@LAB.LOCAL.
        """
        name = self.get(source)
        if uid and self.get(uid):
            self.copy(path + ".uid", uid, flag=True)
        if name:
            prefix, _, user = name.rpartition("\\")
            if "\\" in prefix:
                user, prefix = name, ""
            if ticket and "@" in name:
                user, _, prefix = name.rpartition("@")
            if user not in _EMPTY:
                self.set(path + ".name", user, source, column="user" if index else "", flag=True)
                if prefix:
                    self.set(path + ".domain", prefix, source, flag=True)
                elif domain and "\\" not in name:
                    self.copy(path + ".domain", domain, flag=True)

    def header(self, xml: bool) -> None:
        """Set the time, host and log details available in the Windows record.

        xml selects the field names of the XML form.
        """
        self.time("System.TimeCreated.SystemTime" if xml else "export.time")
        host = "System.Computer" if xml else "ComputerName"
        self.host(host if self.get(host) else "export.host")
        self.copy("metadata.log_source", "export.host")
        self.copy(
            "metadata.log_name",
            "export.source"
            if self.get("export.source")
            else "System.Channel"
            if xml
            else "LogName",
        )
        self.copy(
            "metadata.log_provider", "System.Provider.Name" if xml else "SourceName", flag=True
        )
        self.copy("metadata.event_code", "System.EventID" if xml else "EventCode", column="action")
        self.copy("metadata.original_event_uid", "System.EventRecordID" if xml else "RecordNumber")
        self.copy("metadata.log_level", "System.Level" if xml else "Type")
