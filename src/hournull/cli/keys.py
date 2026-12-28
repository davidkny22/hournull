# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build, verify or check answer keys."""

import argparse
import json

from hournull.bench import require_builtin
from hournull.bench.keys import build_keys, check_keys
from hournull.bench.questions import load_questions
from hournull.bench.verify import SCRIPT_SECONDS, verify_keys
from hournull.cli import CommandError
from hournull.config import ConfigError
from hournull.config.schema import Config


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull keys`."""
    commands = parser.add_subparsers(dest="operation", required=True)
    for name, help_text in (
        ("build", "Find each answer in the store and save it as the question's key."),
        (
            "verify",
            "Run each question's script on the downloaded logs and compare its "
            f"answer with the key. A script may take {SCRIPT_SECONDS} seconds.",
        ),
        ("check", "List the questions whose key no longer matches the store."),
    ):
        child = commands.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)
        child.add_argument(
            "folder",
            metavar="SET",
            help="Give public for the questions that come "
            "with hournull, or a directory of your own.",
        )


def run(args: argparse.Namespace, config: Config) -> int:
    """Build, verify or check answer keys, and return 1 if a key disagrees.

    Raise CommandError if a question, a query or a script fails.
    """
    if args.operation != "verify":
        require_builtin(config)
    try:
        questions = load_questions(args.folder, building=args.operation == "build")
        store = config.store
        if args.operation == "verify":
            differences = verify_keys(questions, store.cache_dir)
            for message in differences:
                print(message)
            return int(bool(differences))
        if args.operation == "build":
            for name, profile in build_keys(questions, store.path):
                print(f"Skipped {name} ({profile}) because some datasets are missing.")
            return 0
        disputes = check_keys(questions, store.path)
        label = "stored" if args.folder == "public" else "team"
        for item in disputes:
            print(
                f"{item.question_id} is disputed. The {label} key is {json.dumps(item.key)}. "
                f"The query returned {json.dumps(item.answer)}."
            )
        return int(bool(disputes))
    except ConfigError:
        raise
    except (ValueError, OSError) as exc:
        raise CommandError(str(exc)) from exc
