# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""List, download, export or remove datasets."""

import argparse
import pkgutil
from importlib import import_module
from pathlib import Path
from typing import cast

from hournull import cli
from hournull.bench import require_builtin
from hournull.cli import CommandError
from hournull.config import ConfigError
from hournull.config.datasets import validate_dataset_name
from hournull.config.schema import Config, Scope
from hournull.intake.context import records
from hournull.intake.datasets import Manifest, load_manifests
from hournull.intake.datasets.download import DownloadError, downloaded, fetch_file
from hournull.intake.journal import journal_lock
from hournull.plugins import Registry
from hournull.store.contract import Backend

_CONTEXT = Path(__file__).parents[1] / "data" / "context"


def configure(parser: argparse.ArgumentParser) -> None:
    """Add the arguments of `hournull datasets` and of its subcommands."""
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("list", help="Show which datasets are downloaded and imported.")
    export = commands.add_parser(
        "export", help="Write the benchmark's logs as files for another server.", allow_abbrev=False
    )
    export.add_argument(
        "--variant",
        required=True,
        help="Export the logs as clean, poison-tool_misuse, "
        "poison-answer_corruption or poison-data_leak.",
    )
    export.add_argument(
        "--out", required=True, type=Path, help="Write the files to this new or empty directory."
    )
    export.add_argument(
        "--format",
        choices=["ocsf-jsonl"],
        default="ocsf-jsonl",
        help="Write one OCSF event as JSON on each line. This is the default and the only format.",
    )
    fetch = commands.add_parser(
        "fetch",
        help="Download logs and add their synthetic context to the store.",
        allow_abbrev=False,
    )
    fetch.add_argument(
        "name", nargs="?", help="Download only this dataset. The default is every dataset."
    )
    fetch.add_argument(
        "--profile",
        default="default",
        help="Download the files of this profile, such as windows-security. "
        "The default is default.",
    )
    for item in pkgutil.iter_modules(cli.__path__):
        if item.name.startswith("_datasets_"):
            module = import_module(f"{cli.__name__}.{item.name}")
            name = item.name.removeprefix("_datasets_").replace("_", "-")
            child = commands.add_parser(name, help=module.__doc__, allow_abbrev=False)
            module.configure(child)
            child.set_defaults(dataset_handler=module.run)


def _list(manifests: tuple[Manifest, ...], cache: Path, backend: Backend) -> None:
    reader = backend.open_readonly()
    print("Dataset  Profile  License  Year  Bytes  Downloaded  Imported")
    for manifest in manifests:
        # Context alone makes a dataset visible. Only event partitions have classes.
        try:
            imported = {
                name: bool(reader.schema(Scope(datasets=(name,), classes=("*",))).classes)
                for names in manifest.profiles.values()
                for name in names
            }
            present = {source: downloaded(source, cache) for source in manifest.files}
        except OSError as exc:
            raise CommandError(
                f"hournull could not look into {str(exc.filename or cache)!a}. Check that its "
                "drive answers and that you may open it."
            ) from None
        for profile, names in manifest.profiles.items():
            files = manifest.sources(profile)
            print(
                manifest.name,
                profile,
                ascii(manifest.license)[1:-1],
                manifest.collected,
                sum(f.bytes for f in files),
                "yes" if all(present[f] for f in files) else "no",
                "yes" if all(imported[n] for n in names) else "no",
                sep="  ",
            )


def run(args: argparse.Namespace, config: Config) -> int:
    """List, download, export or remove datasets, and return 0.

    Raise ConfigError for an unknown dataset or profile and CommandError if the work fails.
    """
    if args.operation == "export":
        require_builtin(config)
        import duckdb

        from hournull.bench.export import export
        from hournull.store.locks import Busy

        try:
            count = export(config.store.path, args.variant, args.out)
        except Busy:
            raise CommandError(
                "Another hournull command is using the store. "
                "Wait for it to finish, then try again."
            ) from None
        except FileNotFoundError:
            raise CommandError("A snapshot file is missing. Run hournull poison build.") from None
        except ConfigError:
            raise
        except ValueError as exc:
            raise CommandError(str(exc)) from None
        except (OSError, duckdb.Error, KeyError, TypeError) as exc:
            raise CommandError(
                f"Cannot export the dataset ({type(exc).__name__}). Check that --out "
                "can be written and has free space, or run hournull poison build again."
            ) from None
        print(f"Exported events: {count}.")
        return 0
    if args.operation == "drop":
        try:
            validate_dataset_name(args.name)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
    if hasattr(args, "dataset_handler"):
        result: int = args.dataset_handler(args, config)
        return result
    store = config.store
    components = config.components
    if store.backend == "duckdb":
        components = {**components, "backends": {"duckdb": {"path": store.path}}}
    backend = cast(Backend, Registry().build("backends", store.backend, components))
    try:
        manifests = load_manifests()
        if args.operation == "list":
            _list(manifests, store.cache_dir, backend)
            return 0
        profiles = sorted({key for manifest in manifests for key in manifest.profiles})
        if args.profile not in profiles:
            available = ", ".join(profiles)
            raise ConfigError(
                f"Unknown profile {args.profile!a}. Available profiles are {available}."
            )
        if args.name is not None:
            manifests = tuple(m for m in manifests if m.name == args.name)
            if not manifests:
                raise ConfigError(f"Unknown dataset {args.name!a}. Run hournull datasets list.")
        context = {}
        count = 0
        for manifest in manifests:
            for source in manifest.sources(args.profile):
                fetch_file(source, store.cache_dir)
                count += 1
            path = _CONTEXT / f"{manifest.name}.yaml"
            if path.is_file() or (_CONTEXT.parent / "datasets" / path.name).is_file():
                context[manifest.name] = records(path)
        with journal_lock(store.path, backend):
            for name, rows in context.items():
                backend.replace_context(name, rows)
        print(f"Verified files: {count}. Datasets with a synthetic context: {len(context)}.")
        return 0
    except ConfigError:
        raise
    except (DownloadError, ValueError) as exc:
        raise CommandError(str(exc)) from exc
