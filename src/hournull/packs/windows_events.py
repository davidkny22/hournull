# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Convert Windows events in XML or in the text form of a Splunk export.

The labels in the message of a text export must be in English.
"""

import tomllib
from collections.abc import Iterable
from pathlib import Path

from hournull.intake import ExportInfo

from . import win_message
from .model import ConvertedEvent, Data
from .payload import xml_event
from .win_fields import Windows

with Path(__file__).with_name("event_codes.toml").open("rb") as stream:
    CODES = tomllib.load(stream)


class Event(Windows):
    """Build one event from a Windows record in XML or in the text form of a Splunk export."""

    def __init__(self, raw: Data | str, export: ExportInfo | None):
        line = raw if isinstance(raw, str) else ""
        self.xml = line.lstrip().startswith("<")
        data = xml_event(line) if self.xml else win_message.header(line)
        super().__init__(data or {}, export, flat=True)
        self.header(self.xml)
        if data is None:
            self.result.rejection = "The event XML is invalid."
        self.code = self.get("System.EventID" if self.xml else "EventCode") or ""
        self.channel = self.get("System.Channel" if self.xml else "LogName")
        key = "RenderingInfo.Message" if self.xml else "Message"
        self.copy("message", key, flag=True)
        self.message = self.get(key) or ""
        self.parts = win_message.labels(
            self.message, "Process Command Line" if self.code == "4688" else ""
        )

    def field(self, key: str, label: str) -> str:
        """Return the source name of a value: its key in XML, or its label in the message."""
        if self.xml:
            return "EventData." + key
        return "Message." + label

    def get(self, name: str) -> str | None:
        """Return a field or a message label, or None when it is missing or holds a placeholder."""
        if name.startswith("Message."):
            value = self.parts.get(name.removeprefix("Message."))
            if value:
                self.fields.data[name] = value
                self.fields.read.add((name,))
        return super().get(name)

    def subject(self) -> None:
        """Set the account that performed the action."""
        section = "Creator Subject" if "Creator Subject.Account Name" in self.parts else "Subject"
        self.account(
            "actor.user",
            self.field("SubjectUserName", section + ".Account Name"),
            self.field("SubjectDomainName", section + ".Account Domain"),
            self.field("SubjectUserSid", section + ".Security ID") if self.xml else "",
            index=self.result.class_name != "authentication",
        )

    def fallback(self) -> None:
        """Use the base class, for a record that lacks what its own class requires."""
        self.result.class_name = "base_event"
        self.result.activity = None

    def target(self) -> None:
        """Set the account that the event is about, and the endpoints of a login."""
        destination = "System.Computer" if self.xml else "ComputerName"
        if self.code == "4648":
            target = self.field("TargetServerName", "Target Server.Target Server Name")
            if (self.get(target) or "localhost").casefold() != "localhost":
                destination = target
        if self.result.class_name == "authentication" and not self.get(destination):
            self.fallback()
            return
        section = CODES["sections"].get(self.code, "Target Account")
        label = ".Logon Account" if self.code == "4776" else section + ".Account Name"
        name = self.field("TargetUserName", label)
        sid = "TargetSid" if self.result.class_name == "account_change" else "TargetUserSid"
        domain = "Supplied Realm Name" if self.code == "4768" else "Account Domain"
        if self.code in ("4768", "4771"):
            sid = "TargetSid"
        self.account(
            "user",
            name,
            "" if self.code == "4740" else self.field("TargetDomainName", section + "." + domain),
            self.field(sid, "") if self.xml else "",
            index=self.result.class_name == "authentication",
            ticket=self.code in ("4769", "4770"),
        )
        if "user" not in self.result.event:
            label = ".User ID" if self.code == "4768" else ".Security ID"
            source = self.field(sid, section + label)
            self.get(source)
            value = self.fields.data.get(source)
            if value and value not in ("-", "N/A"):
                self.set("user.uid", value, source, flag=True)
            else:
                self.fallback()
                return
        if self.result.class_name == "account_change":
            return
        self.copy("dst_endpoint.hostname", destination)
        self.number("logon_type_id", self.field("LogonType", ".Logon Type"))
        if self.code in ("4624", "4634", "4647"):
            self.copy("session.uid", self.field("TargetLogonId", section + ".Logon ID"))
        if self.code == "4625":
            self.copy(
                "status_detail",
                self.field("FailureReason", "Failure Information.Failure Reason"),
                flag=True,
            )
        self.copy(
            "auth_protocol",
            self.field(
                "AuthenticationPackageName",
                "Detailed Authentication Information.Authentication Package",
            ),
        )
        address = "Network Address" if self.code == "4648" else "Source Network Address"
        port = "Port" if self.code == "4648" else "Source Port"
        if section == "Account Information":
            address, port = "Client Address", "Client Port"
        ip = self.field("IpAddress", "Network Information." + address)
        self.copy("src_endpoint.ip", ip, column="src_ip")
        self.copy(
            "src_endpoint.hostname",
            self.field("WorkstationName", "Network Information.Workstation Name"),
            flag=True,
        )
        if self.address_present(ip):
            self.number("src_endpoint.port", self.field("IpPort", "Network Information." + port))

    def processes(self) -> None:
        """Set the process that started, ended or acted."""
        launch = self.code == "4688"
        end = self.code == "4689"
        group = "Process Information."
        pid = self.field("ProcessId", group + ("Creator Process ID" if launch else "Process ID"))
        if launch or end:
            own = self.field("NewProcessId", group + "New Process ID") if launch else pid
            if (
                self.integer(own) is None
                or "device" not in self.result.event
                or (
                    "actor" not in self.result.event
                    and not (launch and self.integer(pid) is not None)
                )
            ):
                self.fallback()
                return
        if launch:
            self.number("process.pid", own)
            self.copy(
                "process.path",
                self.field("NewProcessName", group + "New Process Name"),
                column="process",
                flag=True,
            )
            self.copy(
                "process.cmd_line",
                self.field("CommandLine", group + "Process Command Line"),
                flag=True,
            )
        path = self.field(
            "ParentProcessName" if launch else "ProcessName",
            group + ("Creator Process Name" if launch else "Process Name"),
        )
        if self.integer(pid) is not None:
            dest = "process" if end else "actor.process"
            self.number(dest + ".pid", pid)
            self.copy(dest + ".path", path, column="" if launch else "process", flag=True)
        if end:
            self.number("exit_code", self.field("Status", group + "Exit Status"))

    def service(self) -> None:
        """Set the service and what happened to it."""
        self.copy(
            "actor.application.name",
            "System.Provider.Name" if self.xml else "SourceName",
            flag=True,
        )
        self.subject()
        name, state = win_message.service(self.message)
        key = self.field("ServiceName" if self.code == "7045" else "param1", ".Service Name")
        if not (self.get(key) or name) or "device" not in self.result.event:
            self.fallback()
            return
        if self.get(key):
            self.copy("win_service.name", key, flag=True)
        else:
            self.set("win_service.name", name, "Message", flag=True)
        if self.code == "7036":
            value = self.get("EventData.param2")
            if value:
                state = {"running": "Start", "stopped": "Stop"}.get(value.casefold())
            self.result.activity = state
        self.copy("win_service.cmd_line", self.field("ImagePath", ".Service File Name"), flag=True)
        self.copy(
            "win_service.service_start_name",
            self.field("AccountName", ".Service Account"),
            flag=True,
        )
        self.set("win_service.service_start_type_id", 0)
        self.copy(
            "win_service.service_start_type",
            self.field("StartType", ".Service Start Type"),
            flag=True,
        )

    def network(self) -> None:
        """Set the endpoints of a connection and the process that made it."""
        for key, side in (("Source", "src"), ("Dest", "dst")):
            label = "Network Information." + ("Destination" if side == "dst" else "Source")
            address = self.field(key + "Address", label + " Address")
            if not self.address_present(address):
                continue
            self.copy(side + "_endpoint.ip", address, column=side + "_ip")
            self.number(side + "_endpoint.port", self.field(key + "Port", label + " Port"))
        if not ("src_endpoint" in self.result.event or "dst_endpoint" in self.result.event):
            self.fallback()
            return
        pid = self.field("ProcessID", "Application Information.Process ID")
        if self.integer(pid) is None:
            return
        self.number("actor.process.pid", pid)
        self.copy(
            "actor.process.path",
            self.field("Application", "Application Information.Application Name"),
            column="process",
            flag=True,
        )

    def security(self) -> None:
        """Set the class and mapped details of an event from the Security log."""
        for cls in ("authentication", "account_change", "process_activity", "network_activity"):
            if self.code in CODES[cls]:
                self.result.class_name = cls
                self.result.activity = CODES[cls][self.code]
                break
        self.subject()
        if self.result.class_name in ("authentication", "account_change"):
            self.target()
        if self.result.class_name == "network_activity":
            self.network()
        else:
            self.processes()
        audit = self.get("System.Keywords" if self.xml else "Keywords")
        if self.code in ("4625", "4771", "5157") or audit == "Audit Failure":
            self.set("status_id", 2)
        elif audit == "Audit Success" or self.code in ("4624", "5156"):
            self.set("status_id", 1)
        elif audit and audit.startswith("0x"):
            try:
                bits = int(audit, 16)
            except ValueError:
                return
            # Windows reserves keyword bits 52 and 53 for audit failure and success.
            if bits & (1 << 52):
                self.set("status_id", 2)
            elif bits & (1 << 53):
                self.set("status_id", 1)


def convert(raw: Data | str, export: ExportInfo | None) -> Iterable[ConvertedEvent]:
    """Yield the event of one Windows record. It carries a rejection when its XML is invalid."""
    m = Event(raw, export)
    if m.channel == "Security":
        m.security()
    if (m.channel, m.code) in (("Security", "1102"), ("System", "104")):
        m.result.class_name = "event_log_actvity"
        m.result.activity = "Clear"
        if m.xml:
            m.account(
                "actor.user",
                "UserData.LogFileCleared.SubjectUserName",
                "UserData.LogFileCleared.SubjectDomainName",
                "UserData.LogFileCleared.SubjectUserSid",
            )
        m.copy(
            "log_name",
            "UserData.LogFileCleared.Channel"
            if m.get("UserData.LogFileCleared.Channel")
            else "System.Channel"
            if m.xml
            else "LogName",
        )
    provider = m.get("System.Provider.Name" if m.xml else "SourceName")
    if (
        m.channel == "System"
        and m.code in ("7036", "7040", "7045")
        and provider in ("Service Control Manager", "Microsoft-Windows-Service Control Manager")
    ):
        m.result.class_name = "windows_service_activity"
        m.result.activity = CODES["windows_service_activity"].get(m.code)
        m.service()
    m.flags.sort(key=lambda path: path == "metadata.log_provider")
    yield m.finish()
