# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Hash decompressed input and compare earlier files at exact byte boundaries."""

from bisect import insort
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .streams import HEAD_SIZE, open_stream


@dataclass(frozen=True)
class Identity:
    """The SHA-256 and the length of a file's decompressed bytes."""

    sha256: str
    length: int


class Fingerprint:
    """Compute the identity of a file from its bytes, block by block."""

    def __init__(self) -> None:
        self.digest = sha256()
        self.length = 0

    def update(self, block: bytes) -> None:
        """Add the next block of bytes."""
        self.digest.update(block)
        self.length += len(block)

    def identity(self) -> Identity:
        """Return the identity of the bytes added so far."""
        return Identity(self.digest.hexdigest(), self.length)


class Index:
    """The files already read, with their distinct lengths in ascending order."""

    def __init__(self, files: set[Identity]):
        self.files = files.copy()
        self.lengths = sorted({item.length for item in files})
        self.seen = set(self.lengths)

    def add(self, item: Identity) -> None:
        """Add a file, so that later files are compared with it."""
        self.files.add(item)
        if item.length not in self.seen:
            self.seen.add(item.length)
            insort(self.lengths, item.length)


def capture(
    path: Path, known: Index, *, patient: bool = True
) -> tuple[Identity, str, Identity | None]:
    """Return the identity of a file, the reason to skip it and the known file behind that reason.

    For an unread file, the reason is empty and the known file is None. A known file with the same
    content takes priority over one that this file begins with. Wait a moment for a refused file if
    patient is true. Raise OSError, EOFError or zlib.error if the file cannot be read.
    """
    digest = Fingerprint()
    reason = ""
    prefix = None
    with open_stream(path, None, patient=patient) as (_, stream):
        for length in known.lengths:
            while digest.length < length:
                block = stream.read(min(HEAD_SIZE, length - digest.length))
                if not block:
                    return digest.identity(), reason, None
                digest.update(block)
            if digest.identity() in known.files:
                reason = (
                    "This file has grown since it was read. hournull did not import it. "
                    "Put the added lines in a file of their own."
                )
                prefix = digest.identity()
                break
        while block := stream.read(HEAD_SIZE):
            digest.update(block)
    file = digest.identity()
    if file in known.files:
        return file, "This file was already read.", file
    return file, reason, prefix
