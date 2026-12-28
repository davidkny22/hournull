# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Remove a dataset while preserving its original logs."""

from __future__ import annotations

import argparse
import json
from contextlib import ExitStack
from pathlib import Path
from uuid import uuid4

from hournull.bench import require_builtin
from hournull.bench.poison.overlay import retire
from hournull.cli import CommandError
from hournull.config.schema import Config
from hournull.intake.journal import Record, _write, journal_lock, maintenance_lock, source_lock
from hournull.intake.opensearch.ledger import folder
from hournull.shared_files import retry_permission
from hournull.store import DuckDBBackend, validate_dataset_name
from hournull.store.locks import Busy
from hournull.store.removal import dataset_files, remove, remove_sources
from hournull.store.writer import _sync_directory


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull datasets drop`."""
    parser.add_argument("name", help="Remove this dataset from the store.")
    parser.add_argument("--yes", action="store_true", help="Skip confirmation.")


def rewrite(root: Path, records: list[Record], name: str) -> None:
    """Write the import journal again without the records of the named dataset."""
    tmp = root / f"_ingested-{uuid4()}.tmp"
    try:
        with tmp.open("xb") as stream:
            _write(
                stream,
                b"".join(
                    json.dumps(r, separators=(",", ":")).encode() + b"\n"
                    for r in records
                    if r["dataset"] != name
                ),
            )
        retry_permission(lambda: tmp.replace(root / "_ingested.jsonl"), write=True)
        _sync_directory(root)
    finally:
        tmp.unlink(missing_ok=True)


def _has_source_files(root: Path, sources: set[str]) -> bool:
    for source in sources:
        directory = folder(root, source)
        try:
            if any(path.is_file() for path in directory.iterdir()):
                return True
        except FileNotFoundError:
            continue
    return False


def run(args: argparse.Namespace, config: Config) -> int:
    """Remove a dataset after the user confirms, and return 0.

    Raise CommandError if the store does not hold it, another command uses the store or a file
    cannot be removed.
    """
    require_builtin(config)
    try:
        name = validate_dataset_name(args.name)
    except ValueError as exc:
        raise CommandError(str(exc)) from exc
    if not args.yes:
        reply = input(f"Remove dataset {name!a} and its context from the store? [y/N] ")
        if reply.strip().lower() not in ("y", "yes"):
            print("hournull kept the dataset.")
            return 0
    backend = DuckDBBackend(config.store.path)
    root = backend.root
    try:
        with maintenance_lock(root), journal_lock(root, backend) as records, ExitStack() as locks:
            names = {key for key, source in config.sources.items() if source.dataset == name}
            names.update(r["source"] for r in records if r["dataset"] == name and "source" in r)
            for source in sorted(names):
                try:
                    locks.enter_context(source_lock(root, source))
                except Busy as exc:
                    raise CommandError(
                        f"An import is using source {source!a}. "
                        "Stop it or wait for it to finish, then try again."
                    ) from exc
            files = dataset_files(root, name)
            retained = {r["source"] for r in records if "source" in r and r["dataset"] != name}
            sources = names - retained
            if (
                not files
                and not any(r["dataset"] == name for r in records)
                and not _has_source_files(root, sources)
            ):
                raise CommandError(
                    f"The store holds no dataset {name!a}. Check the name and store.path."
                )
            retire(root, files, dataset=name)
            for path in files:
                remove(root, path)
            remove_sources(root, sources)
            rewrite(root, records, name)
    except Busy as exc:
        raise CommandError(
            "Another hournull command is using the store. Wait for it to finish, then try again."
        ) from exc
    except OSError as exc:
        raise CommandError(
            "hournull could not finish removing the dataset. Run drop again."
        ) from exc
    print(f"hournull removed dataset {name!a}.")
    return 0
