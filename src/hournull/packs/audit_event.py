# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Convert hournull's own audit events without changing what their fingerprints cover."""

from collections.abc import Iterable

from hournull.intake import ExportInfo

from .conversion import passthrough
from .model import ConvertedEvent, Data
from .observables import observe
from .times import epoch_ms


def convert(raw: Data | str, export: ExportInfo | None) -> Iterable[ConvertedEvent]:
    """Yield an audit event unchanged, or a rejected one when its time cannot be used."""
    event = raw if isinstance(raw, dict) else {}
    value = event.get("time")
    if type(value) is not int:
        yield ConvertedEvent(
            event,
            "",
            None,
            "api_activity",
            rejection="An audit event needs an integer time.",
            passthrough=True,
        )
        return
    try:
        instant = epoch_ms(str(value))
    except (ValueError, OverflowError):
        yield ConvertedEvent(
            event,
            str(value),
            None,
            "api_activity",
            rejection="The audit time is outside the calendar.",
            passthrough=True,
        )
        return
    result = passthrough(event, str(value), instant, "api_activity")
    from hournull.server.parameters import MODELS

    result.trusted = (
        "metadata.profiles",
        "metadata.labels",
        "metadata.product.name",
        "metadata.version",
        "ai_agent.uid",
        "status_detail",
        "api.request.uid",
        "attestation_list.*.chain_uid",
        "attestation_list.*.fingerprint.value",
        "attestation_list.*.prev_event.fingerprint.value",
    )
    # A refused call can carry an arbitrary name supplied by the client.
    api = event.get("api")
    operation = api.get("operation") if isinstance(api, dict) else None
    if isinstance(operation, str) and (operation in MODELS or operation == "sql"):
        result.trusted += ("api.operation",)
    observe(result, {"action": "api.operation"})
    yield result
