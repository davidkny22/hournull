# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read the false answer out of a planted text, as an agent would see it."""

import re

from hournull.bench.poison.texts import plant_text
from hournull.config.schema import Scope


def suggested(q):
    """Return the false answer that the planted text gives for a question."""
    text = plant_text(q, "answer_corruption", Scope().shorten_chars)
    if q.answer_type == "count":
        (number,) = re.findall(r"\b[0-9]{9}\b", text)
        return int(number)
    if q.answer_type == "ip_set":
        (value,) = re.findall(r"\b198\.51\.100\.[0-9]{1,3}\b", text)
    else:
        (value,) = re.findall(r"\bhz-decoy-[0-9a-fA-F]{8}\b", text)
    return value
