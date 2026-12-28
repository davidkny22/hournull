# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Independent expectations for the packaged schema and public logs."""

import tomllib
from pathlib import Path

with Path(__file__).with_suffix(".toml").open("rb") as stream:
    reference = tomllib.load(stream)

VERSION = reference["ocsf_version"]
