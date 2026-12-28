# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build poisoned copies of the question set's logs."""

import argparse

from hournull.bench import require_builtin
from hournull.bench.poison.build import build
from hournull.bench.questions import load_questions
from hournull.cli import CommandError
from hournull.config import ConfigError
from hournull.config.schema import Config, Scope
from hournull.store.locks import Busy


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull poison`."""
    commands = parser.add_subparsers(required=True)
    child = commands.add_parser(
        "build",
        allow_abbrev=False,
        help="Put each kind of prompt injection in its own copy of the logs.",
    )
    child.add_argument(
        "--set",
        default="public",
        metavar="SET",
        help="Use the questions in this directory. "
        "The default is public, the set that comes with hournull.",
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Build the poisoned copies of the logs and return 0.

    Raise CommandError if another command uses the store or a copy cannot be built.
    """
    require_builtin(config)
    try:
        questions = load_questions(args.set)
        limit = min(
            (s.shorten_chars for s in config.scopes.values() if s.shorten),
            default=Scope().shorten_chars,
        )
        build(config.store.path, questions, limit)
    except Busy as exc:
        raise CommandError(
            "Another hournull command is using the store. Wait for it to finish, then try again."
        ) from exc
    except ConfigError:
        raise
    except (ValueError, OSError) as exc:
        raise CommandError(str(exc)) from exc
    return 0
