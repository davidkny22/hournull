# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Put a literal string into the page without letting it leave its place."""

import re
from html import escape

# Each of these ends a paragraph, or starts or ends an isolation, and could undo <bdi>.
_BREAKS = re.compile("[\x1c-\x1e\x85\u2029\u2066-\u2069]")


def isolated(value: str) -> str:
    """Escape a literal, and keep its text direction from turning the words around it."""
    return f"<bdi>{escape(_BREAKS.sub(chr(0xFFFD), value))}</bdi>"
