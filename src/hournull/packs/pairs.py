# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Scan whitespace-delimited pairs while preserving duplicate keys as text."""

import re

_KEY = re.compile(r'[^\s="]+=')
_WORD = re.compile(r"\S+")
_SPACE = re.compile(r"\s*")


def _quoted(line: str, start: int) -> int | None:
    fallback = None
    pos = start
    while pos < len(line):
        end = line.find('"', pos)
        if end < 0:
            break
        pos = end + 1
        boundary = pos == len(line) or line[pos].isspace()
        # A closing quote takes precedence even when the value ends in key=.
        if boundary and (end == start or line[end - 1] != "\\"):
            gap = _SPACE.match(line, pos)
            if gap and (gap.end() == len(line) or _KEY.match(line, gap.end())):
                return end
        if fallback is not None and end > start and line[end - 1] == "=":
            left = end - 2
            while left >= start and not line[left].isspace() and line[left] not in '="':
                left -= 1
            if left >= start and line[left].isspace() and left < end - 2:
                break
        if boundary:
            fallback = end
    return fallback


# A simple quoted value ends before the next key or the end of the line.
# Leave ambiguous quotes and duplicate keys to the full scanner.
_TOKEN = re.compile(r'([^\s="]+)=("[^"]*(?<!\\)"(?=\s*(?:[^\s="]+=|\Z))(?=\s|\Z)|(?!")\S*)|(\S+)')


def kv(line: str) -> dict[str, str] | None:
    """Return the key=value pairs of a line, or None when it has none.

    Other words and repeated keys go under the key text.
    """
    # A syslog priority can touch the first key without a separating space.
    if line.startswith("<"):
        line = re.sub(r"^(<[0-9]+>)(?=date=)", r"\1 ", line)
    result = {}
    words = []
    for key, value, word in _TOKEN.findall(line):
        if word:
            if "=" in word:
                return _scan(line)
            words.append(word)
        elif key == "text" or key in result:
            return _scan(line)
        else:
            result[key] = value[1:-1] if value.startswith('"') else value
    if not result:
        return None
    if words:
        result["text"] = " ".join(words)
    return result


def _scan(line: str) -> dict[str, str] | None:
    result = {}
    words = []
    found = False
    pos = 0
    while word := _WORD.search(line, pos):
        pos = word.end()
        pair = _KEY.match(line, word.start())
        if not pair:
            words.append(word[0])
            continue
        key = pair[0][:-1]
        start = pair.end()
        if line.startswith('"', start):
            end = _quoted(line, start + 1)
            if end is None:
                end = len(line)
            value = line[start + 1 : end].replace('\\"', '"')
            pos = end + 1
        else:
            value = line[start:pos]
        found = True
        if key == "text" or key in result:
            words.append(line[pair.start() : pos])
        else:
            result[key] = value
    if not found:
        return None
    if words:
        result["text"] = " ".join(words)
    return result
