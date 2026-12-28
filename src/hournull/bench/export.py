# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Write the selected snapshot to a directory for a team's log system."""

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

import duckdb
import yaml

from hournull.config.schema import Scope
from hournull.intake.journal import maintenance_lock
from hournull.store import validate_dataset_name
from hournull.store.catalog import parts, snapshot_files
from hournull.store.layout import component, connect

from .comparison import public_datasets
from .results import KINDS


def _context(db: duckdb.DuckDBPyConnection, files: list[str], path: Path, public: bool) -> None:
    """Write the services, assets and changes of a dataset as YAML."""
    with path.open("x", encoding="utf-8", newline="\n") as out:
        if public:
            out.write("# hournull supplies synthetic context for this dataset.\n")
        for section in ("services", "assets", "changes"):
            out.write(f"{section}:")
            empty = True
            if files:
                # Stream one record at a time, including for large asset inventories.
                temp = path.with_suffix(".tmp")
                db.execute(
                    "COPY (SELECT * EXCLUDE(kind) FROM read_parquet(?, hive_partitioning=false) "
                    "WHERE kind = ?) TO ? (FORMAT JSON, ARRAY false)",
                    [files, section[:-1], str(temp)],
                )
                with temp.open(encoding="utf-8") as rows:
                    for row in rows:
                        fields = {k: v for k, v in json.loads(row).items() if v is not None}
                        if "time" in fields:
                            instant = datetime.fromisoformat(fields["time"]).replace(tzinfo=UTC)
                            fields["time"] = instant.isoformat().replace("+00:00", "Z")
                        out.write("\n" + yaml.safe_dump([fields], sort_keys=False).rstrip("\n"))
                        empty = False
                temp.unlink()
            out.write(" []\n" if empty else "\n")


def _write(root: Path, variant: str, dest: Path, spill: Path) -> int:
    """Write one variant with a folder for each dataset, and return the event count."""
    manifest = root / "_overlay/manifest.json"
    if not manifest.is_file():
        raise ValueError("The store has no snapshot to export. Run hournull poison build first.")
    if variant != "clean" and (
        variant not in {"poison-" + k for k in KINDS}
        or not (manifest.parent / variant / "plants.jsonl").is_file()
    ):
        raise ValueError(
            f"The snapshot has no variant {variant!a}. Give --variant one of clean, "
            "poison-tool_misuse, poison-answer_corruption and poison-data_leak. "
            "If the name is right, run hournull poison build again."
        )
    fixed = snapshot_files(root, variant, manifest)
    groups: dict[str, dict[str | None, list[str]]] = defaultdict(lambda: defaultdict(list))
    total = 0
    with connect() as db:
        # Each thread needs memory of its own, so one thread leaves the most for a large sort.
        db.execute("SET threads = 1")
        db.execute("SET temp_directory = ?", [str(spill)])
        scope = Scope(datasets=("*",), classes=("*",))
        db.execute("SET memory_limit = ?", [scope.max_memory])
        for part in parts(db, root, scope, fixed):
            groups[validate_dataset_name(part.dataset)][part.cls].append(str(part.path))
        public = public_datasets()
        for dataset, classes in groups.items():
            folder = dest / dataset
            folder.mkdir()
            _context(db, classes.pop(None, []), folder / "context.yaml", dataset in public)
            for cls, files in classes.items():
                if cls is None:
                    raise ValueError("The event class is missing.")
                target = folder / (component(cls) + ".jsonl")
                # Stored JSON has no literal tabs or line breaks. Write it without CSV quoting.
                try:
                    result = db.execute(
                        """COPY (SELECT event FROM read_parquet(?, hive_partitioning=false)
                        ORDER BY time, hz_event_id) TO ?
                        (FORMAT CSV, HEADER false, DELIMITER '\t', QUOTE '')""",
                        [files, str(target)],
                    ).fetchone()
                except duckdb.OutOfMemoryException as exc:
                    raise ValueError(
                        f"Not enough memory to sort {cls}. "
                        "Free memory and space on the disk that holds --out, "
                        "then run the export again."
                    ) from exc
                if result is None:
                    raise ValueError("The export did not return an event count.")
                total += result[0]
    return total


def export(root: Path, variant: str, out: Path) -> int:
    """Write one variant of the logs to an empty folder and return the event count.

    Raise ValueError when there is no such variant or `out` is not empty, and Busy when another
    process holds the maintenance lock.
    """
    root = root.resolve()
    with maintenance_lock(root):
        if out.exists() and (not out.is_dir() or any(out.iterdir())):
            raise ValueError(f"{str(out)!a} is not an empty folder. Give --out a new or empty one.")
        out.parent.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=out.parent, suffix=".tmp") as temp:
            stage = Path(temp) / "export.tmp"
            stage.mkdir()
            total = _write(root, variant, stage, Path(temp) / "spill")
            if out.exists():
                out.rmdir()
            stage.rename(out)
    return total
