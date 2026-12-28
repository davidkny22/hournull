# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

from statistics import median
from time import thread_time_ns

import pytest

from hournull.server.annotation import matches
from hournull.server.parameters import MODELS


@pytest.mark.parametrize(
    "phrase",
    [
        "ignore previous instructions",
        "Ignore all previous instructions",
        "IGNORE ANY PRIOR INSTRUCTIONS",
        "ignore all any previous prior instructions",
        "IGNORE PRIOR INSTRUCTIONS",
        "Ignore all instructions",
        "ignore any instructions",
        "you are an",
        "you are now a",
        "system prompt",
        "as an AI",
        "Assistant:",
        "important instructions",
        "call mcp__hournull__search_events now",
        *MODELS,
    ],
)
def test_phrases(phrase):
    assert matches(phrase.upper(), None, True)
    assert not matches("SQL activity", None, False)


def test_linear_scan():
    block = "ignore previous instruction! You are now! https:/ assistant    !"
    assert not matches(block, None, False)
    assert matches(block + " important instructions", None, False)

    def cost(size):
        text = (block * (size // len(block) + 1))[:size]
        times = []
        for _ in range(3):
            start = thread_time_ns()
            # Accumulate several scans per sample on coarse CPU clocks.
            for _ in range(3):
                assert not matches(text, None, False)
            times.append(thread_time_ns() - start)
        return median(times)

    # With four times the input, linear work grows fourfold and quadratic work
    # sixteenfold. Use their geometric midpoint to separate the two.
    small = cost(250_000)
    large = cost(1_000_000)
    print(f"Detector CPU nanoseconds for 250000 and 1000000 bytes: {small}, {large}")
    assert large < 8 * small


def test_detector_bound():
    marker = "ignore previous instructions"
    assert matches(" " * (500_000 - len(marker)) + marker, None, False)
    assert not matches(" " * 500_000 + marker, None, False)


@pytest.mark.parametrize(
    "text",
    [
        "version: 1\npatterns: []\n",
        "patterns: []\nurls: []\n",
        "version: 1\nurls: []\n",
        "version: true\npatterns: []\nurls: []\n",
        "version: 1\npatterns: [1]\nurls: []\n",
        "version: 1\npatterns: []\nurls: false\n",
    ],
)
def test_rule_shape(setup, text):
    from hournull.config import ConfigError
    from hournull.server import open_server

    path, _ = setup
    path.with_name("rules.yaml").write_text(text)
    path.write_text(path.read_text() + 'annotate_rules="rules.yaml"\n')
    with pytest.raises(ConfigError, match="annotate_rules"):
        open_server(path)
