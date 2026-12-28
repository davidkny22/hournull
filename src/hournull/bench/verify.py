# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Compare independent raw-file answers with stored keys."""

import json
import subprocess
import sys
from pathlib import Path

from hournull.evidence import instant, resolution
from hournull.intake.datasets import load_manifests
from hournull.intake.datasets.download import downloaded

from .questions import Question
from .values import equal, normalize

# Allow a script to stream the full raw dataset, but bound a stalled read.
SCRIPT_SECONDS = 600
_CONTEXT = Path(__file__).parents[1] / "data" / "context"


def _derive(question: Question, profile: str, cache: Path) -> object:
    """Run the derivation script of a question and return the JSON it prints.

    Raise ValueError when the script fails, runs too long or prints no JSON.
    """
    script = question.path.parent / question.derivation["script"]
    context = _CONTEXT / f"{question.dataset}.yaml"
    label = f"{question.id} ({profile})"
    try:
        result = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-I",
                str(script.resolve()),
                profile,
                str(cache.resolve()),
                str(context),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=SCRIPT_SECONDS,
            check=True,
        )
        return json.loads(result.stdout.decode("utf-8"))
    except subprocess.TimeoutExpired as exc:
        raise ValueError(
            f"{label} exceeded {SCRIPT_SECONDS} seconds in its derivation script. "
            "Make the script read less, then run hournull keys verify with the question set again."
        ) from exc
    except subprocess.CalledProcessError as exc:
        # A script names what it found in its last line, which can quote the logs.
        lines = exc.stderr.decode("utf-8", "replace").split("\n")
        reason = next((f" {line.strip()[:300]!a}" for line in reversed(lines) if line.strip()), "")
        raise ValueError(
            f"The derivation script of {label} failed. "
            f"It must print one JSON answer and exit with 0.{reason}"
        ) from exc
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(
            f"hournull could not read a JSON answer from the derivation script of {label}. "
            "Check that the script runs and prints one JSON answer and nothing else."
        ) from exc


def _agrees(question: Question, key: object, answer: object) -> bool:
    """Return whether two answers match, within the time resolution for a timestamp."""
    kind = question.answer_type
    if kind != "timestamp" or "unanswerable" in (key, answer):
        return equal(kind, key, answer)
    # Two logs of one event can round its time differently.
    left, right = (instant(normalize(kind, value)) for value in (key, answer))
    return abs(left - right) < resolution(question.time_resolution)


def verify_keys(questions: tuple[Question, ...], cache: Path) -> list[str]:
    """Compare each stored key with the answer its script finds in the raw logs.

    Return a sentence for each disagreement. Skip unavailable optional profiles. Raises
    ValueError for a missing default download, a missing key or a missing or failed script.
    """
    manifests = {m.name: m for m in load_manifests()}
    fetched: dict[str, list[str]] = {}
    skipped: set[tuple[str, str]] = set()
    differences = []
    for q in questions:
        if not q.derivation:
            raise ValueError(
                f"{q.id} has no derivation.script. "
                "Add the path of a script that finds the answer in the raw logs."
            )
        manifest = manifests.get(q.dataset)
        if q.dataset not in fetched:
            if manifest:
                verified = {f: downloaded(f, cache) for f in manifest.files}
                fetched[q.dataset] = sorted(
                    (p for p in manifest.profiles if all(verified[f] for f in manifest.sources(p))),
                    key=lambda p: len(manifest.datasets(p)),
                )
            else:
                fetched[q.dataset] = ["default"]
        available = fetched[q.dataset]
        profiles = manifest.profiles if manifest else {"default": (q.dataset,)}
        for profile in dict.fromkeys([*profiles, *q.keys]):
            if profile not in available and (q.dataset, profile) not in skipped:
                skipped.add((q.dataset, profile))
                print(
                    f"Skipped {q.dataset} ({profile}). Its files are not all downloaded, "
                    "or no dataset list names the profile. "
                    f"Run hournull datasets fetch --profile {profile} if a list names it."
                )
        if "default" not in available:
            raise ValueError(f"{q.id} needs the default profile. Run hournull datasets fetch.")
        for profile in available:
            if profile not in q.keys:
                raise ValueError(
                    f"{q.id} has no keys.{profile}. Run hournull keys build with the question set, "
                    "or write the answer under keys in its question file."
                )
            answer = _derive(q, profile, cache)
            try:
                matches = _agrees(q, q.keys[profile], answer)
            except ValueError as exc:
                raise ValueError(f"{q.id} ({profile}) produced an invalid answer. {exc}") from exc
            if not matches:
                differences.append(f"{q.id} ({profile}) disagrees with its derivation.")
        if "official_answer" in q.source:
            largest = available[-1]
            if not equal(q.answer_type, q.keys[largest], q.source["official_answer"]):
                differences.append(f"{q.id} ({largest}) disagrees with source.official_answer.")
    return differences
