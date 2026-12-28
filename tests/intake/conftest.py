# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Install an isolated mapping pack for command tests."""

from pathlib import Path

import pytest

from hournull import ocsf, plugins


@pytest.fixture(scope="module")
def installed_entries():
    """Return the installed entry points, read once per module."""
    # The log fixtures vary data files, but the installed entry points stay fixed.
    return tuple(plugins.entry_points())


@pytest.fixture
def logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, installed_entries) -> Path:
    """Install the pack local in an empty working folder and return the folder for its logs."""
    monkeypatch.setattr(plugins, "entry_points", lambda: installed_entries)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOURNULL_PATH", str(tmp_path))
    packs = tmp_path / "packs"
    packs.mkdir()
    (packs / "local.yaml").write_text(
        f"""pack: local
version: 1
ocsf_version: "{ocsf.version}"
match:
  native: {{json_has_field: at}}
routes:
  - class: base_event
    when: {{field: skip, exists: false}}
    map:
      time: {{from: at, parse: iso8601}}
      message: {{from: msg}}
      severity_id: {{from: level, transform: [int]}}
    flagged: [message]
    observables: {{host: message}}
""",
        encoding="ascii",
    )
    directory = tmp_path / "logs"
    directory.mkdir()
    return directory
