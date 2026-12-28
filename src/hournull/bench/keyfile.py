# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Write the keys of a question file without changing its other fields."""

import json
import shutil
from pathlib import Path
from tempfile import NamedTemporaryFile

import yaml

from hournull.shared_files import retry_permission
from hournull.yaml_reader import safe_load

from .questions import Question
from .values import Value


class QuestionChanged(ValueError):
    """The file no longer contains the question used to derive the keys."""


def _check_source(question: Question) -> None:
    try:
        if question.path.read_bytes() == question.raw:
            return
    except FileNotFoundError:
        pass
    raise QuestionChanged(
        f"{str(question.path)!a} changed while its keys were being built. "
        "Run hournull keys build with the question set again."
    )


def _end(node: yaml.Node) -> int:
    # Block collections end at the next field, beyond any intervening comments.
    """Return the position in the file at which a YAML value ends."""
    if isinstance(node, yaml.MappingNode) and not node.flow_style and node.value:
        return _end(node.value[-1][1])
    if isinstance(node, yaml.SequenceNode) and not node.flow_style and node.value:
        return _end(node.value[-1])
    return node.end_mark.index


def write_keys(question: Question, changes: dict[str, Value]) -> None:
    """Write the changed keys into the question file and leave its other fields as they are.

    Raise QuestionChanged when the file changed after it was loaded, and ValueError when the keys
    cannot be replaced safely.
    """
    if not changes:
        retry_permission(lambda: _check_source(question))
        return
    path = question.path
    raw = question.raw
    text = raw.decode("utf-8")
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        raise ValueError(f"{question.id} needs a question mapping.")
    keys = {**question.keys, **changes}
    encoded = json.dumps(keys)
    for key, value in root.value:
        if key.value == "keys":
            start, end = value.start_mark.index, _end(value)
            if start <= key.end_mark.index:
                raise ValueError(
                    f"{question.id} gives keys as a YAML alias, which hournull cannot replace. "
                    "Write the value under keys itself, "
                    "then run hournull keys build with the question set again."
                )
            prefix = " " if start == end else ""
            suffix = text[end:]
            if text[:end].endswith("\n"):
                suffix = ("\r\n" if text[:end].endswith("\r\n") else "\n") + suffix
            updated = text[:start] + prefix + encoded + suffix
            break
    else:
        if root.flow_style:
            start = root.end_mark.index - 1
            updated = text[:start] + ', "keys": ' + encoded + text[start:]
        else:
            start = root.start_mark.index
            newline = "\r\n" if "\r\n" in text else "\n"
            updated = (
                text[:start]
                + "keys: "
                + encoded
                + newline
                + " " * root.start_mark.column
                + text[start:]
            )
    try:
        expected = safe_load(text, timestamps_as_text=True)
        expected["keys"] = keys
        candidate = safe_load(updated, timestamps_as_text=True)
        # Compare typed YAML documents. Python equality alone equates true and 1.
        if yaml.safe_dump(candidate) != yaml.safe_dump(expected):
            raise ValueError("The edit changed the document.")
    except (yaml.YAMLError, ValueError, RecursionError, TypeError) as exc:
        raise ValueError(
            f"{question.id} has a keys field that hournull cannot replace "
            "without changing other fields. "
            "Write keys without a YAML anchor or alias, "
            "then run hournull keys build with the question set again."
        ) from exc
    if updated == text:
        retry_permission(lambda: _check_source(question))
        return
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)

    def replace() -> None:
        _check_source(question)
        shutil.copymode(path, temp)
        temp.replace(path)

    try:
        temp.write_bytes(updated.encode("utf-8"))
        retry_permission(replace, write=True)
    finally:
        temp.unlink(missing_ok=True)
