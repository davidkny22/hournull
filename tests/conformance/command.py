# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Load a private copy of the example through its distribution metadata."""

import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "plain-file-store"


def install(root):
    """Copy the example store to root and register it. Return the folder of the copy."""
    package = root / "plain_file_store"
    shutil.copytree(EXAMPLE / package.name, package, ignore=shutil.ignore_patterns("__pycache__"))
    project = tomllib.loads((EXAMPLE / "pyproject.toml").read_text())["project"]
    dist = root / f"{package.name}-{project['version']}.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text(f"Name: {project['name']}\nVersion: {project['version']}\n")
    entries = project["entry-points"]["hournull.backends"]
    (dist / "entry_points.txt").write_text(
        "[hournull.backends]\n" + "".join(f"{key}={value}\n" for key, value in entries.items())
    )
    return package


def invoke(root, name):
    """Run hournull conformance on the named backend and return the finished process."""
    (root / "hournull.toml").write_text(f'[store]\nbackend="{name}"\n')
    return subprocess.run(
        [sys.executable, "-m", "hournull", "conformance"],
        cwd=root,
        env={**os.environ, "PYTHONPATH": str(root)},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
