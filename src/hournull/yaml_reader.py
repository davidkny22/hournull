# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read YAML files and report where a mapping gives the same key more than once."""

from typing import Any

import yaml


class RepeatedNames(ValueError):
    """A mapping gives the same key more than once."""


class _Loader(yaml.SafeLoader):
    def __init__(self, stream: bytes | str) -> None:
        super().__init__(stream)
        self.repeats: list[str] = []
        self._lines: dict[yaml.MappingNode, dict[object, int]] = {}

    def compose_node(self, parent: yaml.Node | None, index: yaml.Node | int | None) -> yaml.Node:
        """Check each written key once, using the alias line even when its node is shared."""
        if not isinstance(parent, yaml.MappingNode) or index is not None:
            return super().compose_node(parent, index)
        event = self.peek_event()  # type: ignore[no-untyped-call]
        node = super().compose_node(parent, index)
        if isinstance(node, yaml.ScalarNode):
            # Merge and value tags are handled by flatten_mapping, not scalar constructors.
            if node.tag in ("tag:yaml.org,2002:merge", "tag:yaml.org,2002:value"):
                name = node.value
            else:
                name = self.construct_object(node)
            line = event.start_mark.line + 1
            lines = self._lines.setdefault(parent, {})
            if name in lines:
                first = lines[name]
                earlier = "one on the same line" if first == line else f"the one on line {first}"
                self.repeats.append(
                    f"The key {name!a} on line {line} repeats {earlier}. Combine them into one."
                )
            else:
                lines[name] = line
        return node


class _TextLoader(_Loader):
    """Leave dates and times as text for the caller to validate."""


_TextLoader.add_constructor("tag:yaml.org,2002:timestamp", lambda loader, node: node.value)


def safe_load(
    stream: bytes | str, *, timestamps_as_text: bool = False, errors: list[str] | None = None
) -> Any:
    """Return one document or raise a YAML error for invalid syntax.

    Raise ValueError for repeated names unless errors is supplied to collect them
    alongside other validation errors.
    """
    loader = (_TextLoader if timestamps_as_text else _Loader)(stream)
    try:
        data = loader.get_single_data()
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        if errors is None and loader.repeats:
            raise RepeatedNames("\n".join(loader.repeats)) from exc
        raise
    finally:
        loader.dispose()
        if errors is not None:
            errors.extend(loader.repeats)
    if errors is None and loader.repeats:
        raise RepeatedNames("\n".join(loader.repeats))
    return data
