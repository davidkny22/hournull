# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Verify cached bytes and publish only complete downloads."""

import hashlib
import sys
from http.client import HTTPException
from pathlib import Path
from urllib.request import urlopen

from hournull.shared_files import is_file, retry_permission

from .manifest import Source


class DownloadError(Exception):
    """A source could not be verified or saved."""


def downloaded(source: Source, cache: Path) -> bool:
    """Return whether the cache holds the file at its listed size. The SHA-256 is not checked."""
    path = source.target(cache)
    return (
        retry_permission(lambda: is_file(path))
        and retry_permission(path.stat).st_size == source.bytes
    )


def _verified(source: Source, cache: Path) -> bool:
    path = source.target(cache)
    if not retry_permission(lambda: is_file(path)):
        return False
    with retry_permission(lambda: path.open("rb")) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == source.sha256


def fetch_file(source: Source, cache: Path) -> None:
    """Download a file to the cache, unless a copy with the right SHA-256 is there.

    Remove a cached copy with the wrong SHA-256. Raise DownloadError for that copy, and when the
    download fails or does not match the dataset list.
    """
    target = source.target(cache)
    label = f"{source.dataset}/{source.filename}"
    temporary = None
    terminal = sys.stderr.isatty()
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.resolve().is_relative_to(cache.resolve()):
            raise DownloadError(
                f"{label} points outside {str(cache)!a}. Remove the link at {str(target)!a} or at "
                "its folder."
            )
        if target.exists():
            if _verified(source, cache):
                return
            retry_permission(target.unlink, write=True)
            raise DownloadError(
                f"{label} failed verification. hournull removed it. "
                "Run hournull datasets fetch again."
            )
        digest = hashlib.sha256()
        count = 0
        # Bound each network wait while allowing large files to stream indefinitely.
        with urlopen(source.url, timeout=60) as response:  # noqa: S310
            if response.status != 200:
                raise DownloadError(
                    f"The server answered the request for {label} with HTTP {response.status}, not "
                    "200. Check its url in the dataset list."
                )
            # Bound the name and separate equal filenames across datasets.
            partial = cache / (hashlib.sha256(label.encode()).hexdigest() + ".partial")
            partial.unlink(missing_ok=True)
            with partial.open("xb") as stream:
                temporary = partial
                # A block of 1 MiB bounds memory and limits progress to one update per block.
                while block := response.read(1024 * 1024):
                    count += len(block)
                    if count > source.bytes:
                        raise DownloadError(
                            f"{label} is larger than the dataset list says. "
                            "Check its url and bytes there."
                        )
                    digest.update(block)
                    stream.write(block)
                    if terminal:
                        print(
                            f"\r{label}  {count}/{source.bytes} bytes",
                            end="",
                            file=sys.stderr,
                            flush=True,
                        )
        if count != source.bytes or digest.hexdigest() != source.sha256:
            raise DownloadError(
                f"{label} does not have the size and SHA-256 of the dataset list. "
                "Run the command again. If that fails, check its url, bytes and sha256 there."
            )
        retry_permission(lambda: temporary.replace(target), write=True)
    except (OSError, HTTPException, ValueError) as exc:
        raise DownloadError(
            f"Could not fetch {label} ({type(exc).__name__}). "
            "Check the network connection, its url in the dataset list "
            f"and the access rights of {str(cache)!a}."
        ) from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
            if terminal:
                print(file=sys.stderr)
