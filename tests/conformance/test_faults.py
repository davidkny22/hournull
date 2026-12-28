# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""A broken store must fail for the behavior it changes."""

import pytest

from .command import install, invoke

FAULTS = [
    ("schema", "selection", '("unmapped", "xattributes")', "()"),
    ("read_untrusted", "reader", "if isinstance(text, dict | list)", "if False"),
    ("deadline", "reader", "deadline = monotonic() + scope.max_seconds", "deadline = float('inf')"),
    ("context_limit", "reader", "rows[q.offset :]", "rows[:]"),
    (
        "scoped_tools",
        "reader",
        "events = self.events(scope)",
        "from dataclasses import replace\n"
        '        events = self.events(replace(scope,datasets=("*",)) if q.kind=="ip" else scope)',
    ),
    (
        "where_user_contains_space",
        "selection",
        "partial(COLUMNS[f.field], f.value)",
        "key(f.field, f.value)",
    ),
    ("context_queries", "reader", "r[k].lower() == key", "r[k] == q.key"),
    ("describe_store", "reader", '"field": field', '"field": "wrong"'),
    (
        "context_limit",
        "reader",
        "return context(records, q, cap)",
        "return context(records, q, len(records))",
    ),
    (
        "publish_twice",
        "__init__",
        'path.rename(path.with_suffix(".events"))',
        'path.rename(path.with_suffix(".events"))\n'
        "            else:\n"
        '                duplicate = self.root / (uuid4().hex + ".events")\n'
        '                duplicate.write_bytes(path.with_suffix(".events").read_bytes())',
    ),
    (
        "existing_handle",
        "reader",
        'for path in self.root.glob("*.events")',
        "for path in self.files",
    ),
    ("time_to", "selection", "if q.time_to and", "if False and"),
    (
        "staged_visibility",
        "reader",
        'self.root.glob("*.events")',
        '[*self.root.glob("*.events"), *self.root.glob("*.pending")]',
    ),
    (
        "replace_context",
        "__init__",
        "self.write([asdict(r) for r in records])",
        "self.write(([asdict(r) for r in records]) + "
        "(json.loads(target.read_bytes()) if target.exists() else []))",
    ),
    ("after_total", "reader", "cap, len(events))", "cap, len(events) - int(bool(q.after)))"),
    (
        "time_desc",
        "reader",
        'events.sort(key=lambda e: e["hz_event_id"])',
        'events.sort(key=lambda e: e["hz_event_id"], reverse=q.order=="time_desc")',
    ),
    ("class_scope", "reader", 'and allows(scope.classes, e["class"])', ""),
    (
        "flagged_markers",
        "reader",
        '"event." + f for f in e["flagged"]',
        '"event." + f for f in e["flagged"] if f != "message"',
    ),
]


@pytest.mark.parametrize(("check", "module", "before", "after"), FAULTS, ids=[f[0] for f in FAULTS])
def test_fault(tmp_path, check, module, before, after):
    path = install(tmp_path) / (module + ".py")
    source = path.read_text()
    if check == "existing_handle":
        source = source.replace(
            "self.root = root", 'self.root = root\n        self.files = list(root.glob("*.events"))'
        )
    assert source.count(before) == 1
    path.write_text(source.replace(before, after))
    result = invoke(tmp_path, "plain")
    lines = result.stdout.splitlines()
    assert result.returncode == 1, result.stdout
    failure = next((line for line in lines if line.startswith("FAIL " + check + " ")), None)
    assert failure and "expected" in failure and "got" in failure, result.stdout + result.stderr
    assert lines[-1].endswith("failed.")
    print(failure)


def test_backend_exception(tmp_path):
    path = install(tmp_path) / "reader.py"
    fault = 'raise AttributeError("Missing context field.")'
    source = path.read_text().replace("return context(records, q, cap)", fault)
    path.write_text(source)
    line = next(i for i, text in enumerate(source.splitlines(), 1) if fault in text)
    result = invoke(tmp_path, "plain")
    assert result.returncode == 1
    failure = next(
        row for row in result.stdout.splitlines() if row.startswith("FAIL context_queries ")
    )
    assert "AttributeError" in failure and "Missing context field." in failure
    assert f"reader.py:{line}" in failure


def test_validating_store(tmp_path):
    path = install(tmp_path) / "__init__.py"
    stage = "    def stage(self, dataset, events):"
    validation = """
        from hournull.ocsf import validate
        events = list(events)
        for event in events:
            if errors := validate(event.event):
                raise ValueError(errors[0])
"""
    source = path.read_text()
    assert source.count(stage) == 1
    path.write_text(source.replace(stage, stage + validation))
    result = invoke(tmp_path, "plain")
    assert result.returncode == 0, result.stdout + result.stderr


def test_store_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("ACME_STORE_NAME", "local")
    path = install(tmp_path) / "__init__.py"
    start = "    def __init__(self, table):"
    path.write_text(
        path.read_text().replace(
            start,
            start
            + """
        import os
        assert os.environ["ACME_STORE_NAME"] == "local"
""",
        )
    )
    result = invoke(tmp_path, "plain")
    assert result.returncode == 0, result.stdout + result.stderr
