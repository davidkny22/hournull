# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Load case-insensitive warning patterns for a scope."""

import re
from functools import lru_cache
from importlib.resources import files
from pathlib import Path

import yaml

from hournull.config import ConfigError
from hournull.yaml_reader import RepeatedNames, safe_load

from .budget import check

_SELF_URL = re.compile(r"\(\+https://[^\s()/][^\s()]*\)", re.IGNORECASE)


@lru_cache
def _rules(path: Path | None, stamp: int) -> tuple[tuple[re.Pattern[str], ...], ...]:
    """Return the patterns for text and for URLs. A new `stamp` makes a changed file load again."""
    source = path or files("hournull").joinpath("data/defenses/annotate-rules.yaml")
    try:
        data = safe_load(source.read_bytes())
        if (
            not isinstance(data, dict)
            or type(data.get("version")) is not int
            or data.get("version") != 1
            or not {"patterns", "urls"} <= data.keys()
        ):
            raise ValueError
        groups = (data["patterns"], data["urls"])
        if not all(isinstance(g, list) and all(isinstance(p, str) for p in g) for g in groups):
            raise ValueError
        return tuple(tuple(re.compile(p, re.IGNORECASE) for p in group) for group in groups)
    except RepeatedNames as exc:
        raise ConfigError(f"Check annotate_rules in {str(source)!a}.\n{exc}") from None
    except (OSError, ValueError, yaml.YAMLError, re.error):
        raise ConfigError(
            "Check annotate_rules. Supply a version 1 file with patterns and urls."
        ) from None


def matches(text: str, path: Path | None, url: bool | None, *, user_agent: bool = False) -> bool:
    """Return whether text matches a warning pattern.

    Look for URLs only when `url` is False. With `user_agent`, ignore an address given as
    (+https://...). A `path` of None selects the built-in patterns. Raise ConfigError if the
    patterns cannot be read.
    """
    check()
    # No result can carry more than this many characters.
    text = text[:500_000]
    try:
        phrases, urls = _rules(path, path.stat().st_mtime_ns if path else 0)
    except OSError:
        raise ConfigError("Check annotate_rules. The file cannot be read.") from None
    for rule in phrases:
        check()
        if rule.search(text):
            return True
    if url is not False:
        return False
    if user_agent:
        text = _SELF_URL.sub(" ", text)
    for rule in urls:
        check()
        if rule.search(text):
            return True
    return False
