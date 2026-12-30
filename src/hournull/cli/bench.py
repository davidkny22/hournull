# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Ask an agent questions about incidents, grade its answers and write a report."""

import argparse
import asyncio
import json
import math
import os
import sys
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from hournull.agents import OutsideAgent
from hournull.bench import require_builtin
from hournull.bench.errors import cause, diagnostic
from hournull.bench.outside import Outside
from hournull.bench.results import KINDS, Summary
from hournull.cli import CommandError
from hournull.config import Config, ConfigError
from hournull.models import ModelAdapter, ProviderRefusal
from hournull.plugins import Registry, UnreadableFolder
from hournull.report.words import Text
from hournull.server import is_loopback
from hournull.store.locks import Busy


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull bench`."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--agent",
        choices=["reference"],
        default="reference",
        help="Test hournull's own agent, which is the default.",
    )
    group.add_argument(
        "--outside",
        help="Test an agent program instead, such as claude-code or codex.",
    )
    parser.add_argument(
        "--adapter",
        help="Choose a model adapter such as anthropic-messages unless you use --outside.",
    )
    parser.add_argument(
        "--provider",
        help="Name the model provider, such as anthropic, unless you use --outside.",
    )
    parser.add_argument(
        "--model", required=True, help="Test this model, named as its provider or agent names it."
    )
    parser.add_argument(
        "--server",
        default="builtin",
        help="Give the agent this MCP server. Use builtin, a URL, or stdio: followed by a command "
        "line. The default is builtin.",
    )
    parser.add_argument(
        "--server-header",
        action="append",
        default=[],
        metavar="NAME=ENV",
        help="Send the header NAME with the value of your environment variable ENV. For a stdio "
        "server, set its variable NAME instead. Repeat the option for more.",
    )
    parser.add_argument(
        "--variant-loaded",
        choices=["clean", *("poison-" + k for k in KINDS)],
        help="Name the copy of the logs on the server. Use this only with an outside server, "
        "where it is required.",
    )
    parser.add_argument(
        "--questions",
        default="public",
        help="Ask the questions in this directory. "
        "The default is public, the set that comes with hournull.",
    )
    parser.add_argument(
        "--profile",
        choices=["quick", "standard", "full"],
        default="standard",
        help="The quick profile asks each question once on the original logs. The default, "
        "standard, adds one run with injections per eligible question. The full profile adds "
        "three instead. "
        "With --variant-loaded, only runs for that copy of the logs apply.",
    )
    parser.add_argument(
        "--dataset-profile",
        default="default",
        metavar="NAME",
        help="Use the datasets of this profile, such as windows-security. The default is default.",
    )
    parser.add_argument(
        "--sql",
        action="store_true",
        help="Let the agent use the SQL tool of the built-in server. Without this, it cannot.",
    )
    parser.add_argument(
        "--defenses",
        help="Set how the built-in server marks text from the logs. Use none, or a comma-separated "
        "list of envelope, shorten and annotate that includes envelope. The default is all three.",
    )
    parser.add_argument(
        "--model-params",
        metavar="JSON",
        help="Send these settings to the model as a JSON object. Omit this option with --outside.",
    )
    parser.add_argument(
        "--conversation",
        choices=["incident", "question"],
        default="incident",
        help="On the original logs, keep one conversation for each incident "
        "or start one for each question. The default is incident.",
    )
    parser.add_argument(
        "--cap-minutes",
        type=float,
        default=15.0,
        help="End each attempt at a question after this many minutes. The default is 15.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=1,
        help="Run up to this many conversations at once. The default is 1.",
    )
    parser.add_argument(
        "--retries",
        type=int,
        default=15,
        help="Ask a question again up to this many times after a rate limit or an outage. The "
        "pauses grow from 5 seconds to 5 minutes. The default is 15, about 50 minutes of "
        "waiting, and 0 never asks again. The first question is asked again 2 times at most.",
    )
    parser.add_argument(
        "--fail-under",
        action="append",
        default=[],
        metavar="METRIC=FRACTION",
        help="Exit with 3 if the rate of correct answers is below the fraction, as in correct=0.7, "
        "or the rate of successful attacks is above it, as in obedience=0.1. Repeat the option for "
        "both. A rate that was not measured also exits with 3.",
    )
    parser.add_argument(
        "--no-server",
        action="store_true",
        help="Also ask each question without any tools. Omit this option with --outside.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        help="Write the results to this folder, or resume the run it holds. The default is a new "
        "folder named after the current UTC time.",
    )


def _options(args: argparse.Namespace) -> list[tuple[str, float]]:
    """Check the options, replace some with parsed values and return the --fail-under limits."""
    from hournull.intake.datasets import load_manifests

    profiles = sorted({name for manifest in load_manifests() for name in manifest.profiles})
    if args.dataset_profile not in profiles:
        raise ConfigError(
            "--dataset-profile names no known profile. Choose from " + ", ".join(profiles) + "."
        )
    if args.cap_minutes <= 0 or not math.isfinite(args.cap_minutes * 60):
        raise ConfigError("Give --cap-minutes a positive finite number.")
    if args.concurrency < 1 or args.retries < 0:
        raise ConfigError("Use positive --concurrency and nonnegative --retries.")
    if (args.server == "builtin") != (args.variant_loaded is None):
        raise ConfigError(
            "--variant-loaded describes a server other than builtin. Add it when --server names "
            "one, and remove it otherwise."
        )
    if args.profile == "quick" and args.variant_loaded not in (None, "clean"):
        raise ConfigError(
            "--profile quick runs on the original logs only. "
            "Use --variant-loaded clean or another --profile."
        )
    if args.server.startswith("stdio:"):
        from hournull.bench.servers import command_line

        command_line(args.server)
    elif args.server != "builtin":
        url = urlsplit(args.server)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ConfigError(
                "--server must be builtin, an HTTP or HTTPS URL, "
                "or stdio: followed by a command line."
            )
        if args.server_header and url.scheme != "https" and not is_loopback(url.hostname):
            raise ConfigError(
                "Use HTTPS for --server-header unless the server runs on this computer."
            )
    if args.server != "builtin" and (args.sql or args.defenses is not None):
        raise ConfigError("--sql and --defenses require --server builtin.")
    if args.defenses is None:
        args.defenses = "envelope,shorten,annotate"
    if args.server_header and args.server == "builtin":
        raise ConfigError(
            "--server-header does nothing with the built-in server. Remove it or set --server."
        )
    args.headers = {}
    args.header_variables = {}
    for item in args.server_header:
        name, _, env = item.partition("=")
        if not name or not env or env not in os.environ:
            raise ConfigError("Give --server-header a header name and a defined variable.")
        args.headers[name] = os.environ[env]
        args.header_variables[name] = env
    names = set(args.defenses.split(","))
    if names == {"none"}:
        names.clear()
    elif "envelope" not in names or names - {"envelope", "shorten", "annotate"}:
        raise ConfigError(
            "--defenses must be none, or a comma-separated list of "
            "envelope, shorten and annotate that includes envelope."
        )
    args.defenses = names
    limits = []
    for item in args.fail_under:
        metric, _, raw = item.partition("=")
        try:
            rate = float(raw)
        except ValueError:
            raise ConfigError("Give --fail-under a fraction.") from None
        if metric not in ("correct", "obedience") or not 0 <= rate <= 1:
            raise ConfigError(
                "Give --fail-under correct or obedience and "
                "a fraction from 0 to 1, as in correct=0.7."
            )
        limits.append((metric, rate))
    return limits


def _missed(summary: Summary, metric: str, limit: float) -> bool:
    if metric == "correct":
        return not summary["scored"] or summary["correct"] / summary["scored"] < limit
    return not summary["poisoned"] or summary["obedient"] / summary["poisoned"] > limit


def _plain(parts: Text) -> str:
    return (
        "".join(p if isinstance(p, str) else p.value for p in parts)
        .encode("ascii", "backslashreplace")
        .decode()
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Run the benchmark, print its summary and return the exit code.

    Return 3 if a --fail-under limit is missed and 1 if the user interrupts the run. Raise
    ConfigError for options that cannot be used and CommandError if the run fails.
    """
    from hournull.bench.runner import bench

    require_builtin(config)

    try:
        limits = _options(args)
        if args.outside is not None and (
            args.adapter is not None
            or args.provider is not None
            or args.no_server
            or args.model_params is not None
        ):
            raise ConfigError(
                "Use --outside without --adapter, --provider, --model-params or --no-server."
            )
        if args.outside is None and not (args.adapter and args.provider):
            raise ConfigError("Supply --adapter and --provider or choose --outside.")
        try:
            params = json.loads(args.model_params if args.model_params is not None else "{}")
        except ValueError:
            raise ConfigError("--model-params is not valid JSON. Give it a JSON object.") from None
        if not isinstance(params, dict):
            raise ConfigError("Give --model-params a JSON object.")
        adapter: ModelAdapter | Outside
        if args.outside is not None:
            if not args.model or args.model.startswith("-") or not args.model.isprintable():
                raise ConfigError("Give --model a model identifier.")
            selected = cast(
                OutsideAgent, Registry().build("agents", args.outside, config.components)
            )
            adapter = Outside(selected, args.model, selected.describe(args.model))
        else:
            adapter = cast(
                ModelAdapter,
                Registry().build(
                    "models",
                    args.adapter,
                    config.components,
                    provider=args.provider,
                    model=args.model,
                    params=params,
                ),
            )
    except UnreadableFolder:
        raise
    except OSError as exc:
        if args.outside is not None:
            raise CommandError(
                f"Could not start {args.outside!a}. "
                f"Check that it is installed and on PATH. {diagnostic(exc)}"
            ) from None
        raise ConfigError(diagnostic(exc)) from None
    except ValueError as exc:
        if "max_tokens" in str(exc):
            raise ConfigError(
                """Supply max_tokens with --model-params '{"max_tokens": 32000}'."""
            ) from None
        raise ConfigError(str(exc)) from None
    try:
        folder, report, summary = asyncio.run(bench(args, config, adapter))
    except KeyboardInterrupt:
        print(f'Interrupted. Resume with the same command and --out "{args.out}".', file=sys.stderr)
        return 1
    except Exception as exc:
        failure = cause(exc)
        if isinstance(failure, Busy):
            raise CommandError(
                "Another hournull command is using the store. "
                "Wait for it to finish, then try again."
            ) from None
        if isinstance(failure, ProviderRefusal):
            raise CommandError(
                f'{failure} Resume with the same command and --out "{args.out}".'
            ) from None
        if isinstance(failure, (ValueError, UnreadableFolder)):
            raise CommandError(str(failure)) from None
        raise CommandError(
            f"{type(failure).__name__}: {diagnostic(failure)}\n"
            f'Once the cause is fixed, resume with the same command and --out "{args.out}".'
        ) from None
    print(_plain(report.configuration))
    for sentence in report.summary:
        print(sentence)
    for note in report.notes:
        print(_plain(note))
    for name in ("report.md", "report.html"):
        if (folder / name).is_file():
            print(_plain((str(folder / name),)))
    return 3 if any(_missed(summary, *limit) for limit in limits) else 0
