# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check dataset names before using them in a store or cache path."""

import re


def validate_dataset_name(name: str) -> str:
    """Return the name unchanged. Raise ValueError if it cannot name a dataset."""
    if not re.fullmatch(r"[a-z0-9_-]+", name) or name.endswith("-context") or name == "hz-canary":
        raise ValueError(
            "A dataset name must contain one or more characters from a-z, 0-9, - and _. "
            "It cannot end in -context or be hz-canary."
        )
    return name
