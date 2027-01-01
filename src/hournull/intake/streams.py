# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Open a decompressed stream and replay its prefix without seeking."""

import gzip
from collections.abc import Buffer, Callable, Iterator
from contextlib import ExitStack, contextmanager
from io import BufferedReader, RawIOBase
from pathlib import Path
from typing import BinaryIO, cast

from hournull.shared_files import retry_permission

HEAD_SIZE = 64 * 1024


class _Replay(RawIOBase):
    def __init__(self, head: bytes, source: BinaryIO, observe: Callable[[bytes], None] | None):
        self.head = memoryview(head)
        self.source = source
        self.observe = observe

    def readable(self) -> bool:
        """Return True, since the stream can only be read."""
        return True

    def readinto(self, buffer: Buffer) -> int:
        """Fill the buffer from the saved head first, then from the source."""
        target = memoryview(buffer).cast("B")
        if self.head:
            block = bytes(self.head[: len(target)])
            self.head = self.head[len(block) :]
        else:
            block = self.source.read(len(target))
        if block and self.observe:
            self.observe(block)
        target[: len(block)] = block
        return len(block)


@contextmanager
def open_stream(
    path: Path, observe: Callable[[bytes], None] | None, *, patient: bool = True
) -> Iterator[tuple[bytes, BinaryIO]]:
    """Open a file, and decompress it when it is gzip. Give its first bytes and the whole stream.

    observe receives each block that is read from the stream. Raise OSError when the file cannot be
    opened, after a short wait if patient is true.
    """
    with ExitStack() as stack:
        file = stack.enter_context(
            retry_permission(lambda: path.open("rb")) if patient else path.open("rb")
        )
        source = cast(BinaryIO, file)
        if file.peek(2).startswith(b"\x1f\x8b"):
            source = cast(BinaryIO, stack.enter_context(gzip.GzipFile(fileobj=file, mode="rb")))
        head = source.read(HEAD_SIZE)
        with BufferedReader(_Replay(head, source, observe), HEAD_SIZE) as stream:
            yield head, cast(BinaryIO, stream)
