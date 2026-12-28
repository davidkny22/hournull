# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Exercise each registered store through the installed command."""

import pytest

from hournull.conformance.suite import CHECKS
from hournull.plugins import Registry
from tests.conformance.command import install, invoke


@pytest.mark.parametrize("name", sorted({"plain", *Registry().names("backends")}))
def test_backend(tmp_path, name):
    if name == "plain" and name not in Registry().names("backends"):
        install(tmp_path)
    run = invoke(tmp_path, name)
    assert run.returncode == 0, run.stdout + run.stderr
    lines = run.stdout.splitlines()
    assert lines == [
        *(f"PASS {check.__name__}" for check in CHECKS),
        f"{len(CHECKS)} passed, 0 failed.",
    ]
    again = invoke(tmp_path, name)
    assert again.returncode == 1
    assert "already holds a dataset" in again.stdout
