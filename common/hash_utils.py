"""
Streaming SHA-256 over plaintext file bytes (never ciphertext-only integrity).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import BinaryIO, Iterator, Union

BLOCK_SIZE = 1024 * 1024  # 1 MiB read blocks for hashing I/O


def sha256_streaming_reader(reader: BinaryIO, *, chunk_size: int = BLOCK_SIZE):
    """Update a SHA-256 digest from a binary stream without loading whole file."""
    h = hashlib.sha256()
    while True:
        block = reader.read(chunk_size)
        if not block:
            break
        h.update(block)
    return h


def sha256_file(path: Union[str, Path], *, chunk_size: int = BLOCK_SIZE) -> bytes:
    """Return raw 32-byte SHA-256 of file at path."""
    p = Path(path)
    with p.open("rb") as f:
        return sha256_streaming_reader(f, chunk_size=chunk_size).digest()


def sha256_hex_file(path: Union[str, Path], *, chunk_size: int = BLOCK_SIZE) -> str:
    return sha256_file(path, chunk_size=chunk_size).hex()


def iter_file_chunks(
    path: Union[str, Path], *, chunk_size: int, start: int = 0
) -> Iterator[bytes]:
    """Yield file chunks from optional byte offset (for resumable sends)."""
    p = Path(path)
    with p.open("rb") as f:
        if start:
            f.seek(start)
        while True:
            block = f.read(chunk_size)
            if not block:
                break
            yield block


class StreamingSha256:
    """Incremental SHA-256 for receivers that see plaintext chunk-by-chunk."""

    __slots__ = ("_h",)

    def __init__(self) -> None:
        self._h = hashlib.sha256()

    def update(self, data: bytes) -> None:
        self._h.update(data)

    def digest(self) -> bytes:
        return self._h.digest()

    def hexdigest(self) -> str:
        return self._h.hexdigest()
