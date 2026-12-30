# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Convert Sysmon XML, including variable lists of named image hashes."""

from collections.abc import Iterable
from pathlib import PureWindowsPath

from hournull.intake import ExportInfo
from hournull.ocsf.schema import objects
from hournull.ocsf.validation import scalar_error

from .model import ConvertedEvent, Data
from .payload import xml_event
from .required import complete
from .win_fields import WINDOWS, Windows


def _file(m: Windows, path: str, key: str) -> None:
    source = "EventData." + key
    value = m.get(source)
    if not value:
        return
    m.copy(path + ".path", source, flag=True)
    m.set(path + ".name", PureWindowsPath(value).name, source, flag=True)
    m.set(path + ".type_id", 0)
    key = "EventData.Hashes" if m.get("EventData.Hashes") else "EventData.Hash"
    hashes = m.get(key)
    if not hashes:
        return
    # Keep the original list as evidence for algorithms without a schema identifier.
    pairs = dict(part.split("=", 1) for part in hashes.split(",") if "=" in part)
    for algorithm, number in WINDOWS["hashes"].items():
        if algorithm in pairs:
            prefix = path + ".hashes.0"
            m.set(prefix + ".algorithm_id", number)
            m.set(prefix + ".value", pairs[algorithm], key, column="file_hash", flag=True)
            m.fields.read.discard((key,))
            break


def _fits(kind: str, name: str, value: object) -> bool:
    """Return whether a value can be stored in an attribute of an OCSF object."""
    return value is not None and not scalar_error(objects[kind].attributes[name], value)


def _process(m: Windows, target: str, prefix: str, index: bool) -> None:
    """Set a process, unless the record has no ID for it, which OCSF requires."""
    source = "EventData." + prefix
    pid = source + ("ProcessID" if m.get(source + "ProcessID") else "ProcessId")
    guid = source + ("ProcessGUID" if m.get(source + "ProcessGUID") else "ProcessGuid")
    if not (_fits("process", "pid", m.integer(pid)) or _fits("process", "uid", m.get(guid))):
        return
    m.number(target + ".pid", pid)
    m.copy(target + ".uid", guid)
    m.copy(target + ".cmd_line", source + "CommandLine", flag=True)
    m.copy(target + ".path", source + "Image", column="process" if index else "", flag=True)


def _located(m: Windows, side: str) -> bool:
    """Return whether the record holds an address or a host name for this side."""
    return any(
        _fits("network_endpoint", name, m.get(f"EventData.{side}{field}"))
        for name, field in (("ip", "Ip"), ("hostname", "Hostname"))
    )


def _network(m: Windows) -> None:
    for side, key in (("src", "Source"), ("dst", "Destination")):
        path = side + "_endpoint."
        source = "EventData." + key
        m.copy(path + "ip", source + "Ip", column=side + "_ip")
        m.copy(path + "hostname", source + "Hostname", flag=True)
        if _located(m, key):
            m.number(path + "port", source + "Port")
    m.set("connection_info.direction_id", 0)
    m.copy("connection_info.protocol_name", "EventData.Protocol")
    m.copy("connection_info.direction", "EventData.Direction")


def _driver_message(m: Windows) -> None:
    parts = []
    sources = []
    for key in ("ImageLoaded", "Hashes", "Hash", "Signed", "Signature", "SignatureStatus"):
        source = "EventData." + key
        if value := m.get(source):
            parts.append(f"{key}={value}")
            sources.append("{" + source + "}")
            m.fields.get(source, consume=True)
    if parts:
        m.set("message", " ".join(parts), " ".join(sources), flag=True)
    else:
        m.copy("message", "RenderingInfo.Message", flag=True)


def _details(m: Windows, code: str | None, cls: str) -> None:
    """Set the processes and what the class of the event describes."""
    if code in ("8", "10"):
        _process(m, "actor.process", "Source", True)
        _process(m, "process", "Target", False)
        m.account("actor.user", "EventData.SourceUser")
        m.account("process.user", "EventData.TargetUser", index=False)
    elif code in ("1", "5"):
        _process(m, "process", "", True)
        _process(m, "actor.process", "Parent" if code == "1" else "", False)
        m.copy("process.working_directory", "EventData.CurrentDirectory", flag=True)
        m.copy("process.integrity", "EventData.IntegrityLevel")
        m.copy("actor.session.uid", "EventData.LogonId")
        if code == "1":
            _file(m, "process.file", "Image")
    else:
        _process(m, "actor.process", "", True)
    if code == "3":
        _network(m)
    elif code == "7":
        m.set("module.load_type_id", 0)
        _file(m, "module.file", "ImageLoaded")
    elif cls == "file_activity":
        _file(m, "file", "TargetFilename")
    elif cls == "registry_key_activity":
        m.copy("reg_key.path", "EventData.TargetObject", flag=True)
    elif cls == "registry_value_activity":
        m.copy("reg_value.data", "EventData.Details", flag=True, json_value=True)
        source = "EventData.TargetObject"
        if value := m.get(source):
            m.set("reg_value.name", value.rpartition("\\")[2], source, flag=True)
            m.copy("reg_value.path", source, flag=True)
    elif code == "22":
        m.copy("query.hostname", "EventData.QueryName", column="domain", flag=True)
        m.copy("src_endpoint.hostname", "System.Computer")
        m.copy("status_code", "EventData.QueryStatus")


def _mapped(data: Data, export: ExportInfo | None, base: bool) -> Windows:
    """Return the event of a record, in the class of its event number or as a base event."""
    m = Windows(data, export, flat=True)
    m.header(True)
    code = m.get("System.EventID")
    kind = m.get("EventData.EventType") if code in ("12", "13", "14") else code
    table = WINDOWS["registry"] if code in ("12", "13", "14") else WINDOWS["sysmon"]
    cls, activity = ("base_event", None) if base else table.get(kind, ("base_event", None))
    m.result.class_name, m.result.activity = cls, activity
    pair = code in ("8", "10")
    if not base:
        _details(m, code, cls)
    elif code != "1":
        # The process that acts. A start names only the one that it starts and its parent.
        _process(m, "actor.process", "Source" if pair else "", True)
        if pair:
            m.account("actor.user", "EventData.SourceUser")
    if not pair or not m.get("EventData.SourceUser"):
        m.account("actor.user", "EventData.User")
    if code == "22":
        m.flags.sort(key=lambda path: path != "query.hostname")
    elif cls == "file_activity":
        m.flags.sort(key=lambda path: path != "file.path")
    elif cls == "registry_value_activity":
        m.flags.sort(key=lambda path: path != "reg_value.data")
    m.copy("message", "RenderingInfo.Message", flag=True)
    return m


def convert(raw: Data | str, export: ExportInfo | None) -> Iterable[ConvertedEvent]:
    """Yield the event of one Sysmon record, or a rejected one when its XML is invalid."""
    data = xml_event(raw) if isinstance(raw, str) else None
    m = Windows(data or {}, export, flat=True)
    if data is None:
        m.result.rejection = "The event XML is invalid."
        yield m.result
        return
    if m.get("System.EventID") == "6":
        m.header(True)
        _driver_message(m)
        m.flags.sort(key=lambda path: path != "message")
        yield m.finish()
        return
    m = _mapped(data, export, base=False)
    if not complete(m.result.event, m.result.class_name):
        m = _mapped(data, export, base=True)
    yield m.finish()
