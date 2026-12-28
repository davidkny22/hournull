# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Read dataset manifests and collect errors before downloading anything."""

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from hournull import plugins
from hournull.config import ConfigError
from hournull.config.datasets import validate_dataset_name
from hournull.yaml_reader import safe_load

_NAME_RULE = "Use only a-z, 0-9, - and _. Do not end the name in -context or use hz-canary."


@dataclass(frozen=True)
class Source:
    """One file to download, with the size and SHA-256 that it must have."""

    url: str
    sha256: str
    bytes: int
    profile: str
    dataset: str

    @property
    def filename(self) -> str:
        """Return the last part of the path in the URL."""
        return urlsplit(self.url).path.split("/")[-1]

    def target(self, cache: Path) -> Path:
        """Return the path of the file in the cache."""
        return cache / self.dataset / self.filename


@dataclass(frozen=True)
class Manifest:
    """One dataset list: its license, the year of its logs, its profiles and its files."""

    name: str
    license: str
    collected: int
    profiles: dict[str, tuple[str, ...]]
    files: tuple[Source, ...]

    def datasets(self, profile: str) -> tuple[str, ...]:
        """Return the datasets of a profile, or of default when the list does not have it."""
        return self.profiles.get(profile, self.profiles["default"])

    def sources(self, profile: str) -> tuple[Source, ...]:
        """Return the files of a profile, or of default when the list does not have it."""
        return tuple(f for f in self.files if f.dataset in self.datasets(profile))


def _name(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        validate_dataset_name(value)
    except ValueError:
        return False
    return True


def _url(value: object) -> bool:
    if not isinstance(value, str) or not value.isascii() or re.search(r"[\x00-\x20\x7f]", value):
        return False
    try:
        url = urlsplit(value)
        address = url.hostname
        port = url.port
    except ValueError:
        return False
    filename = url.path.split("/")[-1]
    return bool(
        url.scheme in ("http", "https")
        and address
        and port != 0
        and url.username is None
        and not url.fragment
        and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.%-]*", filename)
        and not filename.endswith(".")
        # Windows opens a device, not a file, under these names, whatever ending they carry.
        and not re.match(r"(?i)(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)", filename)
    )


def _mapping(value: Any, location: str, errors: list[str]) -> dict[Any, Any]:
    if not isinstance(value, dict):
        errors.append(f"{location} must be a mapping.")
        return {}
    return value


def _read(
    path: Path, errors: list[str], invalid_names: list[str], targets: dict[tuple[str, str], str]
) -> Manifest | None:
    start = len(errors)
    label = ascii(str(path))
    if not _name(path.stem):
        invalid_names.append(f"{label} needs a valid name. {_NAME_RULE}")
    repeats: list[str] = []
    try:
        raw = safe_load(path.read_bytes(), errors=repeats)
    except (OSError, yaml.YAMLError, ValueError, RecursionError) as exc:
        mark = getattr(exc, "problem_mark", None)
        line = f" at line {mark.line + 1}" if mark else ""
        errors.append(
            f"Cannot read YAML from {label}{line}. Check its syntax and that you may read it."
        )
        return None
    finally:
        errors.extend(f"{label}: {issue}" for issue in repeats)
    data = _mapping(raw, label, errors)
    for key in data.keys() - {"license", "collected", "profiles", "files"}:
        errors.append(f"{label}.{key!a} is unknown. Use license, collected, profiles and files.")
    if not isinstance(data.get("license"), str) or not data["license"].strip():
        errors.append(f"{label}.license needs a name.")
    if type(data.get("collected")) is not int or not 1 <= data["collected"] <= 9999:
        errors.append(f"{label}.collected needs a calendar year.")
    profiles = {}
    for profile, names in _mapping(data.get("profiles"), f"{label}.profiles", errors).items():
        loc = f"{label}.profiles.{profile!a}"
        if not _name(profile):
            errors.append(f"{loc} needs a valid name. {_NAME_RULE}")
        elif not isinstance(names, list) or not names:
            errors.append(f"{loc} needs a list of store datasets.")
        elif not all(map(_name, names)):
            invalid_names.append(f"{loc} needs valid dataset names. {_NAME_RULE}")
        elif len(set(names)) != len(names):
            errors.append(f"{loc} repeats a dataset. Name each one once.")
        else:
            profiles[profile] = tuple(names)
    if "default" not in profiles:
        errors.append(f"{label}.profiles.default is required.")
    for profile, names in profiles.items():
        if set(profiles.get("default", ())) - set(names):
            errors.append(f"{label}.profiles.{profile} must include all default datasets.")
    rows = data.get("files")
    if not isinstance(rows, list) or not rows:
        errors.append(f"{label}.files needs a nonempty list.")
        rows = []
    sources = []
    listed = set()
    for index, row in enumerate(rows, 1):
        loc = f"{label}.files[{index}]"
        before = len(errors)
        item = _mapping(row, loc, errors)
        for key in item.keys() - Source.__annotations__.keys():
            errors.append(f"{loc}.{key!a} is unknown. Use url, sha256, bytes, profile and dataset.")
        size, digest = item.get("bytes"), item.get("sha256")
        if type(size) is not int or size < 0:
            errors.append(f"{loc}.bytes must be a nonnegative integer.")
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
            errors.append(f"{loc}.sha256 needs a SHA-256 digest in hexadecimal.")
        profile, dataset = item.get("profile"), item.get("dataset")
        if not isinstance(profile, str) or profile not in profiles:
            errors.append(f"{loc}.profile must name a declared profile.")
        elif dataset not in profiles[profile]:
            errors.append(f"{loc}.dataset must belong to its profile.")
        elif profile != "default" and dataset in profiles.get("default", ()):
            errors.append(f"{loc}.profile must be default for a default dataset.")
        if _name(dataset):
            listed.add(dataset)
        else:
            invalid_names.append(f"{loc}.dataset needs a valid dataset name. {_NAME_RULE}")
        if not _url(item.get("url")):
            errors.append(f"{loc}.url needs an HTTP or HTTPS address with a file name.")
        elif isinstance(dataset, str) and _name(dataset):
            keypair = dataset, urlsplit(item["url"]).path.split("/")[-1].lower()
            if keypair in targets:
                errors.append(
                    f"{loc}.url gives the same dataset and file name as {targets[keypair]}. "
                    "Change one of them."
                )
            targets[keypair] = loc
        if len(errors) == before and _name(dataset):
            sources.append(Source(**{**item, "sha256": item["sha256"].lower()}))
    for profile, names in profiles.items():
        for missing in sorted(set(names) - listed):
            errors.append(
                f"{label}.profiles.{profile} has no files for {missing}. "
                "Add a file or remove the dataset."
            )
    if len(errors) != start:
        return None
    return Manifest(path.stem, data["license"], data["collected"], profiles, tuple(sources))


def load_manifests() -> tuple[Manifest, ...]:
    """Return every dataset list in HOURNULL_PATH and in hournull itself.

    Raise ConfigError for invalid dataset names or duplicate list names. Raise ValueError for
    other problems, including invalid profile names. The message lists every problem.
    """
    errors: list[str] = []
    invalid_names: list[str] = []
    targets: dict[tuple[str, str], str] = {}
    result = []
    names: dict[str, Path] = {}
    for path in plugins.files("datasets"):
        if path.suffix in (".yaml", ".yml"):
            if path.stem in names:
                invalid_names.append(
                    f"Dataset list {path.stem!a} has two files, "
                    f"{str(names[path.stem])!a} and {str(path)!a}. Rename or remove one."
                )
            names[path.stem] = path
            manifest = _read(path, errors, invalid_names, targets)
            if manifest:
                result.append(manifest)
    if invalid_names:
        raise ConfigError("\n".join([*invalid_names, *errors]))
    if errors:
        raise ValueError("\n".join(errors))
    return tuple(result)
