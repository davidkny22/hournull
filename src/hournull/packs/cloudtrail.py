# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Classify CloudTrail operations and resolve the caller in a role session."""

import re
from collections.abc import Iterable

from hournull.intake import ExportInfo
from hournull.ocsf.schema import objects
from hournull.ocsf.validation import scalar_error

from .model import ConvertedEvent, Data
from .record_map import RecordMap


def _activity(name: str, read_only: bool) -> str:
    word = re.match(r"[A-Z][a-z]+", name)
    verb = word[0] if word else ""
    if verb in ("Describe", "List"):
        return "List"
    if read_only:
        return "Read"
    return verb if verb in ("Create", "Update", "Delete") else "Other"


def _identifies_caller(m: RecordMap) -> bool:
    def usable(source: str, obj: str, field: str) -> bool:
        value = m.get("userIdentity." + source)
        return value is not None and not scalar_error(objects[obj].attributes[field], value)

    if usable("principalId", "user", "uid") or usable("invokedBy", "actor", "invoked_by"):
        return True
    if m.get("userIdentity.accountId") and usable("accountId", "account", "uid"):
        return True
    if m.get("userIdentity.type") == "AssumedRole":
        issuer = "sessionContext.sessionIssuer."
        return (
            usable(issuer + "userName", "iam_role", "name")
            or usable(issuer + "arn", "iam_role", "uid")
            or usable("principalId", "session", "uid")
        )
    return usable("userName", "user", "name")


def _caller(m: RecordMap, login: bool) -> None:
    user = "user" if login else "actor.user"
    source = "userIdentity."
    m.copy("actor.invoked_by", source + "invokedBy", flag=True)
    if m.get(source + "type") == "AssumedRole":
        issuer = source + "sessionContext.sessionIssuer."
        m.copy("actor.iam_role.name", issuer + "userName", flag=True)
        m.copy("actor.iam_role.uid", issuer + "arn", flag=True)
        principal = m.get(source + "principalId")
        if isinstance(principal, str) and ":" in principal:
            m.set(
                user + ".name",
                principal.partition(":")[2],
                source + "principalId",
                column="user",
                flag=True,
            )
        m.copy("actor.session.uid", source + "principalId", flag=True)
    else:
        m.copy(user + ".name", source + "userName", column="user", flag=True)
    m.copy(user + ".uid", source + "principalId", flag=True)
    m.copy(user + ".uid_alt", source + "arn", flag=True)
    if m.get(source + "accountId"):
        m.copy(user + ".account.uid", source + "accountId")
    if any(m.get(source + k) for k in ("principalId", "accountId", "userName")):
        m.copy(user + ".type", source + "type")


def convert(raw: Data | str, export: ExportInfo | None) -> Iterable[ConvertedEvent]:
    """Yield the event of one CloudTrail record.

    It is a login, an API call, or a base event when the record names neither a caller nor a user
    agent.
    """
    m = RecordMap(raw if isinstance(raw, dict) else {}, export)
    m.result.trusted = (
        "cloud.provider",
        "cloud.region",
        "cloud.account.uid",
        "metadata.uid",
        "metadata.log_version",
        "api.operation",
        "api.service.name",
        "service.name",
        "actor.user.account.uid",
        "actor.user.type",
        "user.account.uid",
        "user.type",
        "resources.*.type",
        "api.response.error",
    )
    m.time("eventTime")
    name = m.get("eventName")
    identified = _identifies_caller(m)
    login = name == "ConsoleLogin" and identified
    base = not identified and m.get("userAgent") is None
    if login:
        m.result.class_name = "authentication"
        m.result.activity = "Logon"
    elif not base:
        m.result.class_name = "api_activity"
        m.result.activity = _activity(
            name if isinstance(name, str) else "", m.get("readOnly") is True
        )
    m.set("cloud.provider", "AWS")
    m.copy("cloud.region", "awsRegion")
    m.copy("cloud.account.uid", "recipientAccountId")
    m.copy("metadata.uid", "eventID")
    m.copy("metadata.log_version", "eventVersion")
    if not base:
        address = m.get("sourceIPAddress")
        if isinstance(address, str) and scalar_error(
            objects["network_endpoint"].attributes["ip"], address
        ):
            m.copy("src_endpoint.hostname", "sourceIPAddress", flag=True)
        else:
            m.copy("src_endpoint.ip", "sourceIPAddress", column="src_ip")
    m.copy("api.operation", "eventName", column="action")
    m.copy("api.service.name", "eventSource")
    if login:
        m.copy("service.name", "eventSource")
    if not base:
        m.copy("http_request.user_agent", "userAgent", flag=True)
    if m.get("requestID"):
        m.copy("api.request.uid", "requestID", flag=True)
        m.copy("api.request.data", "requestParameters", json_value=True, flag=True)
    m.copy("api.response.data", "responseElements", json_value=True, flag=True)
    m.copy("api.response.error", "errorCode")
    m.copy("api.response.error_message", "errorMessage", flag=True)
    if m.get("errorCode") is not None or m.get("responseElements.ConsoleLogin") == "Failure":
        m.set("status_id", 2)
    elif (
        m.get("responseElements.ConsoleLogin") == "Success" or m.get("responseElements") is not None
    ):
        m.set("status_id", 1)
    if identified:
        _caller(m, login)
    elif not base:
        m.copy("actor.application.name", "userAgent", flag=True)
    resources = m.get("resources")
    if not base and isinstance(resources, list):
        index = 0
        for i, item in enumerate(resources):
            if isinstance(item, dict) and item.get("ARN"):
                m.copy(f"resources.{index}.uid", f"resources.{i}.ARN", flag=True)
                m.copy(f"resources.{index}.type", f"resources.{i}.type")
                index += 1
    yield m.finish()
