# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Convert Sysmon XML, including variable lists of named image hashes."""

from collections.abc import Iterable
from pathlib import PureWindowsPath

from hournull.intake import ExportInfo

from .model import ConvertedEvent, Data
from .payload import xml_event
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


def _process(m: Windows, target: str, prefix: str, index: bool) -> None:
    source = "EventData." + prefix
    m.number(
        target + ".pid", source + ("ProcessID" if m.get(source + "ProcessID") else "ProcessId")
    )
    guid = "ProcessGUID" if m.get(source + "ProcessGUID") else "ProcessGuid"
    m.copy(target + ".uid", source + guid)
    m.copy(target + ".cmd_line", source + "CommandLine", flag=True)
    m.copy(target + ".path", source + "Image", column="process" if index else "", flag=True)


def _network(m: Windows) -> None:
    for side, key in (("src", "Source"), ("dst", "Destination")):
        path = side + "_endpoint."
        source = "EventData." + key
        m.copy(path + "ip", source + "Ip", column=side + "_ip")
        m.copy(path + "hostname", source + "Hostname", flag=True)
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


def convert(raw: Data | str, export: ExportInfo | None) -> Iterable[ConvertedEvent]:
    """Yield the event of one Sysmon record, or a rejected one when its XML is invalid."""
    data = xml_event(raw) if isinstance(raw, str) else None
    m = Windows(data or {}, export, flat=True)
    if data is None:
        m.result.rejection = "The event XML is invalid."
        yield m.result
        return
    m.header(True)
    code = m.get("System.EventID")
    if code == "6":
        _driver_message(m)
        m.flags.sort(key=lambda path: path != "message")
        yield m.finish()
        return
    kind = m.get("EventData.EventType")
    table = WINDOWS["registry"] if code in ("12", "13", "14") else WINDOWS["sysmon"]
    cls, activity = table.get(kind if code in ("12", "13", "14") else code, ("base_event", None))
    m.result.class_name, m.result.activity = cls, activity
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
    if code not in ("8", "10") or not m.get("EventData.SourceUser"):
        m.account("actor.user", "EventData.User")
    if code == "22":
        m.flags.sort(key=lambda path: path != "query.hostname")
    elif cls == "file_activity":
        m.flags.sort(key=lambda path: path != "file.path")
    elif cls == "registry_value_activity":
        m.flags.sort(key=lambda path: path != "reg_value.data")
    m.copy("message", "RenderingInfo.Message", flag=True)
    yield m.finish()
