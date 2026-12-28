# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Recompute the scores and write a report from a results directory."""

import argparse
from pathlib import Path

from hournull.bench.results import result_writer
from hournull.cli import CommandError
from hournull.config import Config
from hournull.report import write_reports


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull report`."""
    parser.add_argument(
        "folder",
        type=Path,
        help="Read results.json from this directory and write the report there.",
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Write the report for a results folder and return 0.

    Raise CommandError if results.json is missing or invalid.
    """
    try:
        with result_writer(args.folder, create=False):
            write_reports(args.folder)
    except KeyError as exc:
        raise CommandError(
            f"The results.json field {exc.args[0]!a} is missing. Restore "
            f"{args.folder / 'results.json'} "
            "from a copy or run the benchmark again."
        ) from None
    except UnicodeError:
        raise CommandError(
            f"{args.folder / 'results.json'} is not valid UTF-8. "
            "Restore it from a copy or run the benchmark again."
        ) from None
    except (OSError, ValueError) as exc:
        raise CommandError(str(exc)) from None
    print("hournull wrote report.md and report.html.")
    return 0
