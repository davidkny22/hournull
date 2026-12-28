# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Bind each event to its predecessor and installation."""

from hashlib import sha256

import rfc8785

from hournull.store.contract import Row


def fingerprint(record: Row) -> Row:
    """Return the SHA-256 of an event as an OCSF fingerprint.

    It covers the event's canonical JSON except for its fingerprint and signatures. The event must
    hold exactly one attestation.
    """
    (entry,) = record["attestation_list"]
    unsigned = {k: v for k, v in entry.items() if k not in ("fingerprint", "signatures")}
    canonical = rfc8785.dumps({**record, "attestation_list": [unsigned]})
    # OCSF assigns algorithm 3 to SHA-256.
    return {"algorithm_id": 3, "value": sha256(canonical).hexdigest()}


def link(record: Row) -> Row:
    """Return the reference to an event that the next event stores as prev_event."""
    (entry,) = record["attestation_list"]
    return {
        "uid": record["metadata"]["uid"],
        "type_uid": record["type_uid"],
        "fingerprint": entry["fingerprint"],
    }


def attest(record: Row, chain_uid: str, previous: Row | None) -> None:
    """Add a fingerprint to the event, and a link to the previous event if there is one."""
    entry: Row = {"chain_uid": chain_uid}
    if previous is not None:
        entry["prev_event"] = link(previous)
    record["attestation_list"] = [entry]
    entry["fingerprint"] = fingerprint(record)
