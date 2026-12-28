# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Test the configured storage backend in an empty store."""

import argparse

from hournull.config import Config


def configure(parser: argparse.ArgumentParser) -> None:
    """Set the description of `hournull conformance`, which has no arguments of its own."""
    parser.description = "Write synthetic datasets to an empty store and check the results."


def run(args: argparse.Namespace, config: Config) -> int:
    """Test the configured store and return 0 if every check passes, or 1 otherwise."""
    from hournull.conformance import suite

    return suite.run(config, args.config)
