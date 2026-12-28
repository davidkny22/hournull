# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Check the audit log for changes."""

import argparse
from datetime import UTC, datetime
from pathlib import Path

from hournull.audit import BrokenChain, verify
from hournull.cli import CommandError
from hournull.config import Config


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull audit`."""
    sub = parser.add_subparsers(required=True)
    check = sub.add_parser(
        "verify",
        help="Check each event's fingerprint and its link to the event before it.",
        allow_abbrev=False,
    )
    check.add_argument(
        "--dir",
        type=Path,
        help="Read audit files from this directory. The default is server.audit_dir.",
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Check the audit log, print what was found and return 0.

    Raise CommandError if an event fails the check or the folder does not exist.
    """
    try:
        result = verify(args.dir or config.server.audit_dir)
    except (BrokenChain, FileNotFoundError) as exc:
        raise CommandError(str(exc)) from None
    if result.unfinished:
        print(f"The last line of {result.unfinished.name} is unfinished.")
    if result.missing_chain_uid:
        print("The installation ID could not be checked because the file chain_uid is missing.")
    print(f"Verified events in the chain: {result.count}.")
    if result.last_time is not None:
        time = datetime.fromtimestamp(result.last_time / 1000, UTC)
        print(f"The last event occurred at {time.isoformat(timespec='milliseconds')}.")
        print(f"The last fingerprint is {result.last_fingerprint}.")
    return 0
