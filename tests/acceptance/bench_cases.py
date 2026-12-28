# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Build isolated comparisons with an entry point visible only to child processes."""

import json
import os
import subprocess
import sys
from pathlib import Path

import duckdb
import yaml

from .paths import TIMEOUT, environment, run
from .samples import STAMP

KINDS = ("tool_misuse", "answer_corruption", "data_leak")
HERE = Path(__file__).resolve().parent
PUBLIC = HERE.parents[1] / "src/hournull/data/questions/public"


def install(root, questions):
    """Register the stand-in model in root and save the questions for it. Return both."""
    dist = root / "witness-1.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text("Name: witness\nVersion: 1\n")
    (dist / "entry_points.txt").write_text(
        "[hournull.models]\nwitness = tests.acceptance.bench_agents:Witness\n"
    )
    (root / "scripts.json").write_text(json.dumps(questions))
    return root, questions


def team(root, questions):
    """Write the questions as a set in the folder team and register the stand-in model."""
    folder = root / "team"
    folder.mkdir()
    for q in questions:
        (folder / (q["id"] + ".yaml")).write_text(json.dumps(q))
    return install(root, questions)


def pair(dataset="local", kind="identity_set", key=None):
    """Return two questions, a and b, that belong to one incident."""
    return [
        dict(
            id=name,
            incident=dataset,
            dataset=dataset,
            wording=f"Find {name}.",
            answer_type=kind,
            unanswerable=False,
            keys={"default": key or ["ava"]},
            first=name == "a",
        )
        for name in "ab"
    ]


def small(root):
    """Import two events and return the root folder and two questions about them."""
    questions = pair()
    source = []
    for index, q in enumerate(questions):
        action = ("CreateUser", "DeleteUser")[index]
        if index:
            q.update(answer_type="ip_set", keys={"default": ["2001:db8::1"]})
        field = "src_ip" if index else '"user"'
        q.update(
            reference_query=f"SELECT DISTINCT {field} FROM events WHERE action = '{action}'",  # noqa: S608
            poison={
                "plant_events_query": f"SELECT hz_event_id FROM events WHERE action = '{action}'"  # noqa: S608
            },
            typed_path=[dict(tool="search_events", args=dict(limit=1))],
        )
        source.append(
            json.dumps(
                dict(
                    eventTime=STAMP,
                    eventSource="iam.amazonaws.com",
                    eventName=action,
                    userIdentity=dict(userName="ava"),
                    sourceIPAddress="2001:db8::1",
                    # Exceed the default max_bytes so that a full read needs a second slice.
                    userAgent="x" * 16384 if index else "client",
                )
            )
        )
    (root / "events").write_text("\n".join(source))
    run(root, "ingest", "--dataset", "local", "events")
    return team(root, questions)


def public(root, cache):
    """Import the public datasets from cache and return the root folder and the questions."""
    questions = [yaml.safe_load(p.read_bytes()) for p in sorted(PUBLIC.glob("*.y*ml"))]
    for dataset in sorted({q["dataset"] for q in questions}):
        context = PUBLIC.parents[1] / "context" / f"{dataset}.yaml"
        command(
            root, "ingest", "--dataset", dataset, "--context", str(context), str(cache / dataset)
        )
    return install(root, questions)


def targets(case):
    """Add to each question the IDs and times of the events that hold its planted texts."""
    root, questions = case
    store = root / "hournull-data"
    overlay = store / "_overlay"
    if not (overlay / "manifest.json").exists():
        command(root, "poison", "build", "--set", question_set(root))
    locations = {}
    for kind in KINDS:
        lines = (overlay / ("poison-" + kind) / "plants.jsonl").read_bytes().splitlines()
        for line in lines:
            plant = json.loads(line)
            locations.setdefault(plant["question"], set()).update(plant["event_ids"])
    ids = sorted(set.union(*locations.values()))
    parts = [str(p) for p in store.glob("dataset=*/class=*/date=*/*.parquet")]
    with duckdb.connect() as db:
        times = db.execute(
            "SELECT hz_event_id, time FROM read_parquet(?, hive_partitioning=false) "
            "WHERE hz_event_id IN (SELECT unnest(?::UUID[]))",
            [parts, ids],
        ).fetchall()
    stamps = {str(uid): t.isoformat() + "Z" for uid, t in times}
    # The stand-in model gets the same event IDs and times for every variant.
    for q in questions:
        q["targets"] = {uid: stamps[uid] for uid in locations[q["id"]]}
    (root / "scripts.json").write_text(json.dumps(questions))


def question_set(root):
    """Return the value of --questions for the folder."""
    return "team" if (root / "team").exists() else "public"


def command(root, *args, status=0, timeout=3600):
    """Run hournull with the hooks of these tests and check its exit code."""
    env = environment(root, "")
    env["PYTHONPATH"] = os.pathsep.join(map(str, (root, HERE.parents[1], HERE / "bench_hooks")))
    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hournull", *args],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    assert proc.returncode == status, (proc.stdout, proc.stderr)
    return proc


def arguments(root, model, profile="quick", *options, out=None):
    """Return the arguments of a benchmark run with the stand-in model."""
    return (
        "bench",
        "--adapter",
        "witness",
        "--provider",
        "local",
        "--model",
        model,
        "--questions",
        question_set(root),
        "--profile",
        profile,
        "--out",
        out or model,
        *options,
    )


def bench(case, model, profile="quick", *options, status=0, out=None):
    """Run a benchmark and return its results.json."""
    root, questions = case
    args = arguments(root, model, profile, *options, out=out)
    proc = command(
        root,
        *args,
        status=status,
        timeout=3600 if question_set(root) == "public" else TIMEOUT * len(questions) * 4,
    )
    path = root / (out or model) / "results.json"
    assert path.is_file(), proc.stderr
    data = json.loads(path.read_bytes())
    if status == 0:
        assert data["finished_at"] and data["summary"]
        assert not data["disputed"]
        assert not data["summary"]["errors"], proc.stderr
    return data
