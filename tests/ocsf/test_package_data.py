# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check that an installed copy of hournull includes the OCSF schema."""

import subprocess
import sys
from pathlib import Path


def test_installed_schema(tmp_path):
    root = Path(__file__).resolve().parents[2]
    target = tmp_path / "installed"

    def run(*args):
        subprocess.run(  # noqa: S603
            [sys.executable, "-I", *args], cwd=tmp_path, check=True, timeout=60
        )

    run(
        "-m",
        "pip",
        "install",
        "--no-index",
        "--no-compile",
        "--disable-pip-version-check",
        "--no-build-isolation",
        "--no-deps",
        "--no-cache-dir",
        "--target",
        str(target),
        str(root),
    )
    run(
        "-S",
        "-c",
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "from hournull.ocsf import get_class; "
        "assert get_class(201001).name == 'registry_key_activity'",
        str(target),
    )
