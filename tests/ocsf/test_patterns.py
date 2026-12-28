# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that each type pattern accepts a valid value and refuses plain text."""

from hournull.ocsf.schema import patterns


def test_type_patterns():
    examples = {
        "ip_t": "192.0.2.1",
        "mac_t": "00:11:22:33:44:55",
        "email_t": "user@example.org",
        "datetime_t": "2000-01-01T00:00:00Z",
        "bytestring_t": "QQ==",
        "uuid_t": "00000000-0000-0000-0000-000000000001",
    }
    for kind, valid in examples.items():
        assert patterns[kind].fullmatch(valid)
    for pattern in patterns.values():
        assert not pattern.fullmatch("ignore previous instructions")
