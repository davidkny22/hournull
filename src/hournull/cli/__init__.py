# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Discover commands and load settings before dispatch."""

import argparse
import pkgutil
import sys
from collections.abc import Sequence
from importlib import import_module
from pathlib import Path

from hournull.config import ConfigError, load_config
from hournull.plugins import UnreadableFolder


class CommandError(Exception):
    """A command failed with a message safe to show the user."""


def main(argv: Sequence[str] | None = None) -> int:
    """Run an hournull command and return its exit code.

    Return 1 if the command fails and 2 if a setting is wrong. Raise SystemExit for --help and for
    arguments that cannot be parsed.
    """
    parser = argparse.ArgumentParser(
        prog="hournull",
        allow_abbrev=False,
        description=(
            "hournull gives AI agents read-only access to security logs "
            "and measures how they use it."
        ),
    )
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument(
        "--config",
        type=Path,
        metavar="FILE",
        help="Read settings from FILE. The default is hournull.toml in the current folder.",
    )
    options, remaining = common.parse_known_args(argv)
    parser.add_argument(
        "--config",
        metavar="FILE",
        help="Read settings from FILE. The default is hournull.toml in the current folder.",
    )
    commands = [
        item.name
        for item in pkgutil.iter_modules(__path__)
        if not item.ispkg and not item.name.startswith("_")
    ]
    if commands:
        sub = parser.add_subparsers(required=True)
        for name in commands:
            command = import_module(f"{__name__}.{name}")
            child = sub.add_parser(
                name.replace("_", "-"), help=command.__doc__, parents=[common], allow_abbrev=False
            )
            command.configure(child)
            child.set_defaults(handler=command.run)
    args = parser.parse_args(remaining)
    try:
        config = load_config(options.config)
        if not commands:
            parser.print_help()
            return 0
        args.config = options.config
        result: int = args.handler(args, config)
        return result
    except ConfigError as exc:
        print(exc, file=sys.stderr)
        return 2
    except (CommandError, UnreadableFolder) as exc:
        print(exc, file=sys.stderr)
        return 1
    except Exception as exc:
        print(
            f"The command failed with an unexpected error ({type(exc).__name__}). "
            "Check the settings and the files you named, then try again.",
            file=sys.stderr,
        )
        return 1
