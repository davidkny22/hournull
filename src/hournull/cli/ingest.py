# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Import log files and context into a dataset."""

import argparse
import math
import os
import sys
from pathlib import Path
from typing import cast

from hournull.cli import CommandError
from hournull.config import ConfigError
from hournull.config.schema import Config
from hournull.intake import folders, opensearch, watch
from hournull.intake.batch import Importer
from hournull.intake.context import ContextError, records
from hournull.intake.datasets import load_manifests
from hournull.intake.journal import BackendMismatch, journal_lock
from hournull.intake.maintenance import maintain
from hournull.packs import load_packs
from hournull.plugins import Registry
from hournull.store import validate_dataset_name
from hournull.store.contract import Backend


def seconds(value: str) -> float:
    """Return a command line value as a positive number of seconds.

    Raise ValueError if it is not a number and ArgumentTypeError if it is not positive and finite.
    """
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("Supply a positive number of seconds.")
    return number


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull ingest`."""
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--dataset", help="Name the destination dataset.")
    target.add_argument("--source", help="Read the named OpenSearch source.")
    parser.add_argument(
        "--since",
        type=opensearch.minute,
        help="With --source, start at this ISO 8601 minute. The default continues the last import, "
        "or starts catch_up_hours ago for a new source.",
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="With --source, keep importing new and late records until you stop the command.",
    )
    parser.set_defaults(usage_error=parser.error)
    parser.add_argument("paths", nargs="*", type=Path, help="Read these files or directories.")
    parser.add_argument("--context", type=Path, help="Replace the dataset's context from YAML.")
    parser.add_argument(
        "--pack",
        help="Use this mapping pack for every record. "
        "By default, hournull picks one for each record.",
    )
    parser.add_argument(
        "--watch",
        type=Path,
        help="Keep importing files from this directory once they stop changing.",
    )
    parser.add_argument(
        "--watch-interval",
        type=seconds,
        default=10,
        help="Wait this many seconds between checks with --watch or --follow (default 10).",
    )
    parser.add_argument(
        "--watch-settle",
        type=seconds,
        default=None,
        help="With --watch, import a file after this many seconds without a change (default 60).",
    )


def run(args: argparse.Namespace, config: Config) -> int:
    """Import logs and context, and return 1 if a file or folder could not be read or imported.

    With --watch or --follow, run until the user interrupts, then return 0. Raise ConfigError or
    CommandError if the import cannot start.
    """
    try:
        return _run(args, config)
    except KeyboardInterrupt:
        if not args.watch and not args.follow:
            raise
        return 0


def _run(args: argparse.Namespace, config: Config) -> int:
    """Import from the paths, the watched folder or the source, and return the exit code."""
    if args.source is not None:
        if args.paths or args.watch or args.context or args.pack is not None or args.watch_settle:
            args.usage_error(
                "--source cannot be used with paths, --watch, --watch-settle, --context or --pack."
            )
        if args.source not in config.sources:
            args.usage_error(
                f"Source {args.source!a} is not in the settings file. "
                "Add it under [sources] or choose another for --source."
            )
        if config.store.backend != "duckdb":
            args.usage_error('--source needs the built-in store. Set store.backend to "duckdb".')
        source = config.sources[args.source]
        args.dataset = source.dataset
        args.pack = source.pack or None
    elif args.since is not None or args.follow:
        args.usage_error("--since and --follow require --source.")
    if args.watch and not args.watch.is_dir():
        raise CommandError("--watch needs a directory.")
    try:
        dataset = validate_dataset_name(args.dataset)
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    try:
        packs = (
            load_packs() if args.paths or args.pack is not None or args.watch or args.source else ()
        )
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
    if args.pack is not None and not any(p.name == args.pack for p in packs):
        available = ", ".join(sorted(p.name for p in packs))
        raise ConfigError(f"Unknown pack {args.pack!a}. Available packs are {available}.")
    registry = Registry()
    store = config.store
    components = config.components
    if store.backend == "duckdb":
        try:
            load_manifests()
        except ConfigError:
            raise
        except (ValueError, OSError):
            # Maintenance reports other failures and retries them on the next pass.
            pass
        components = {**components, "backends": {"duckdb": {"path": store.path}}}
    backend = cast(Backend, registry.build("backends", store.backend, components))
    job = Importer(config, registry, backend, dataset, packs, args.pack)
    if args.watch:
        job.empty_files = set()
    started = watch.now()
    maintain(backend, store.retention_days, started)
    if args.source is not None:
        return opensearch.run(
            job, args.source, args.since, args.follow, args.watch_interval, started
        )
    paths: list[Path] = []
    unavailable: set[Path] = set()
    for path in args.paths:
        # A path that cannot be looked at counts as a file, so that its report gives the reason.
        if os.path.isdir(path):
            candidates, blocked = folders.scan(path)
            unavailable.update(blocked)
            for candidate in candidates:
                try:
                    if folders.details(candidate):
                        paths.append(candidate)
                except OSError as exc:
                    if isinstance(exc, PermissionError) and not folders.is_open(candidate):
                        unavailable.add(candidate.parent)
                    else:
                        paths.append(candidate)
        else:
            paths.append(path)
    folders.warn(unavailable)
    if paths:
        failed = watch.report(job, paths)
    else:
        try:
            with journal_lock(store.path, backend):
                failed = False
        except OSError:
            if not args.watch:
                raise CommandError(
                    f"Cannot open or repair the import journal in {store.path}. Check the folder's "
                    "permissions and free space."
                ) from None
            print(
                f"Cannot open or repair the import journal in {store.path}. Check the folder's "
                "permissions and free space.",
                file=sys.stderr,
            )
            failed = True
    if args.context:
        try:
            context = records(args.context)
            with journal_lock(store.path, backend):
                backend.replace_context(dataset, context)
        except BackendMismatch:
            raise
        except ContextError as exc:
            raise CommandError(f"{str(args.context)!a} has errors.\n{exc}") from exc
        except Exception as exc:
            raise CommandError(
                f"Cannot import the context from {str(args.context)!a}. "
                f"Check that the file can be read and that {store.path} can be written."
            ) from exc
    if args.watch:
        failed |= watch.watch(
            job, args.watch, args.watch_interval, args.watch_settle or 60, started
        )
    return int(failed or bool(unavailable))
