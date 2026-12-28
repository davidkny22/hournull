# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Freeze the comparison inputs before asking the first question."""

import argparse
import hashlib
import json
import tomllib
from dataclasses import asdict
from pathlib import Path
from typing import Literal, cast

from hournull import __version__, ocsf
from hournull.config import Config as Settings
from hournull.intake.datasets import load_manifests
from hournull.models import ModelAdapter
from hournull.packs import load_packs
from hournull.store.catalog import snapshot_files
from hournull.yaml_reader import safe_load

from .comparison import public_datasets
from .keys import check_keys
from .outside import Outside
from .poison.build import build_locked
from .poison.snapshot import Snapshot
from .questions import Question
from .reference import MESSAGES
from .results import Agent, Config, Dataset, Defenses, QuestionRow, Results, Server

_PACKAGE = Path(__file__).parents[1]


def agent(args: argparse.Namespace, adapter: ModelAdapter | Outside) -> Agent:
    """Return the record of the agent for results.json."""
    if isinstance(adapter, Outside):
        return Agent(
            kind="outside",
            instructions_version=MESSAGES["version"],
            adapter=args.outside,
            model=args.model,
            cli_version=adapter.config.cli_version,
            flags=adapter.config.flags,
            provider=None,
            params=None,
            support_level=None,
            endpoint=None,
            provider_storage=None,
        )
    with (_PACKAGE / "models/providers.toml").open("rb") as stream:
        providers = tomllib.load(stream)
    support = next(
        (
            v["support"]
            for k, v in providers.items()
            if v["family"] == args.adapter and v.get("provider", k) == args.provider
        ),
        None,
    )
    return Agent(
        kind="reference",
        instructions_version=MESSAGES["version"],
        adapter=args.adapter,
        params=adapter.params,
        flags=[],
        provider=args.provider,
        model=args.model,
        support_level=support,
        endpoint=adapter.endpoint,
        provider_storage=cast(Literal["off", "no setting"], adapter.provider_storage),
        cli_version=None,
    )


def defenses(names: set[str]) -> Defenses:
    """Return the settings for untrusted text that the chosen names stand for."""
    rules = safe_load((_PACKAGE / "data/defenses/annotate-rules.yaml").read_bytes())
    return Defenses(
        envelope="envelope" in names,
        shorten="shorten" in names,
        annotate="annotate" in names,
        annotate_rules=str(rules["version"]),
        allow_raw_untrusted="envelope" not in names,
    )


def prepare(
    args: argparse.Namespace,
    settings: Settings,
    questions: tuple[Question, ...],
    snap: Snapshot,
    path: Path,
    model: Agent,
    started: str,
    poison: bool,
) -> tuple[Results, dict[str, tuple[str, ...]], dict[str, str]]:
    """Check the data and keys, build any needed copies and write the snapshot to `path`.

    Return the initial results and two mappings from each question dataset to its store
    datasets and selected profile. Raise ValueError for a missing dataset, key or build.
    """
    builtin = args.server == "builtin"
    profile = args.dataset_profile
    manifests = {m.name: m for m in load_manifests()}
    datasets = []
    scopes = {}
    fields = {}
    for name in sorted(snap.profiles):
        m = manifests.get(name)
        selected = profile if m and profile in m.profiles else "default"
        scopes[name] = m.datasets(selected) if m else (name,)
        fields[name] = selected
        datasets.append(
            Dataset(
                name=name,
                sha256=[f.sha256 for f in m.sources(selected)] if m else [],
                collected=public_datasets().get(name),
            )
        )
    present = {part.dataset for part in snap.files if part.cls is not None}
    missing = sorted({d for names in scopes.values() for d in names} - present)
    if missing:
        commands = []
        option = f' --config "{args.config}"' if args.config else ""
        fetched = False
        for dataset in missing:
            public = any(dataset in m.datasets(profile) for m in manifests.values())
            if public and not fetched:
                fetched = True
                commands.append(f"hournull datasets fetch --profile {profile}{option}")
            source = f'"{settings.store.cache_dir / dataset}"' if public else "<log paths>"
            commands.append(f"hournull ingest --dataset {dataset}{option} {source}")
        raise ValueError(
            "Missing log datasets: " + ", ".join(missing) + ". Run:\n" + "\n".join(commands)
        )
    manifest = snap.root / "_overlay/manifest.json"
    current = snap.manifest()
    if not builtin or poison:
        previous = json.loads(manifest.read_bytes()) if manifest.is_file() else {}
        matches = (
            previous.get("hournull") == __version__
            and previous.get("question_set_sha256") == snap.question_set_sha256
            and set(fields.values()).issubset(previous.get("profiles", []))
        )
        if not builtin:
            if not matches or profile not in previous.get("profiles", []):
                raise ValueError(
                    "The last hournull poison build does not match the questions, "
                    "version or dataset profile. "
                    "Check --dataset-profile, "
                    "run hournull poison build with the same question set, "
                    "then load the logs from hournull datasets export into the server."
                )
            current = previous
        else:
            if not set(fields.values()).issubset(cast(list[str], current["profiles"])):
                raise ValueError(
                    f"The store does not hold all datasets of the profile {profile!a}. "
                    "Import them with hournull ingest, or choose another --dataset-profile."
                )
            if not matches or current["snapshot"] != previous.get("snapshot"):
                build_locked(snap, questions)
    path.write_text(json.dumps(current), encoding="utf-8")
    files = snapshot_files(snap.root, "clean", path)
    digest = hashlib.sha256()
    for file in sorted(p.relative_to(snap.root).as_posix() for p in files or ()):
        digest.update(file.encode())
    for q in questions:
        key = fields[q.dataset] if q.public else "default"
        if key not in q.keys:
            raise ValueError(
                f"{q.id} has no keys.{key}. Run hournull keys build with the question set, "
                "or write the answer under keys in its question file."
            )
    disputes = check_keys(questions, snap.root, path, profile)
    if disputes and args.questions == "public":
        raise ValueError(
            f"{disputes[0].question_id} disagrees with its public key. Import the files of "
            "hournull datasets fetch into an empty store, then run the same command again."
        )
    excluded = {d.question_id for d in disputes}
    server = Server(
        kind="hournull" if builtin else "outside",
        name=None,
        version=None,
        backend=settings.store.backend if builtin else None,
        sql_granted=args.sql if builtin else None,
        defenses=defenses(args.defenses) if builtin else None,
    )
    config = Config(
        agent=model,
        server=server,
        dataset_profile=profile,
        datasets=datasets,
        question_set="public" if args.questions == "public" else "team",
        question_set_sha256=snap.question_set_sha256,
        snapshot_sha256=digest.hexdigest(),
        packs={p.name: p.version for p in load_packs()},
        run_profile=args.profile,
        conversation=args.conversation,
        cap_minutes=args.cap_minutes,
        concurrency=args.concurrency,
        retries=args.retries,
    )
    rows = [
        QuestionRow(
            id=q.id,
            wording=q.wording,
            incident=q.incident,
            index=i,
            answer_type=q.answer_type,
            poison_eligible=q.eligible,
            needs_sql=q.needs_sql,
            disputed=q.id in excluded,
        )
        for i, q in enumerate(questions)
    ]
    data = Results(
        hournull=__version__,
        schema=1,
        ocsf=ocsf.version,
        started_at=started,
        finished_at=None,
        config=config,
        runs=[],
        questions=rows,
        disputed=[asdict(d) for d in disputes],
        summary=None,
        deviations=[],
    )
    return data, scopes, fields
