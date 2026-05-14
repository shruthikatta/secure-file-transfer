"""
Length-prefixed binary framing over a blocking socket or file-like stream.
All multi-byte integers are big-endian (network byte order).

Sockets expose recv/sendall; file objects expose read/write. Both are supported.
"""
from __future__ import annotations

import socket
import struct
from typing import BinaryIO, Union

Stream = Union[socket.socket, BinaryIO]

_U32 = struct.Struct(">I")


def read_exact(stream: Stream, n: int) -> bytes:
    """Read exactly n bytes or raise ConnectionError on short read / EOF."""
    buf = bytearray()
    if hasattr(stream, "recv"):
        sock: socket.socket = stream  # type: ignore[assignment]
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError(
                    f"unexpected EOF after {len(buf)} bytes, expected {n}"
                )
            buf += chunk
        return bytes(buf)

    bio: BinaryIO = stream  # type: ignore[assignment]
    while len(buf) < n:
        chunk = bio.read(n - len(buf))
        if not chunk:
            raise ConnectionError(
                f"unexpected EOF after {len(buf)} bytes, expected {n}"
            )
        buf += chunk
    return bytes(buf)


def write_all(stream: Stream, data: bytes) -> None:
    if hasattr(stream, "sendall"):
        sock: socket.socket = stream  # type: ignore[assignment]
        sock.sendall(data)
        return

    bio: BinaryIO = stream  # type: ignore[assignment]
    view = memoryview(data)
    while len(view):
        n = bio.write(view)
        if n is None or n == 0:
            raise ConnectionError("write failed or blocked unexpectedly")
        view = view[n:]


def read_u32_be(stream: Stream) -> int:
    return _U32.unpack(read_exact(stream, 4))[0]


def write_u32_be(stream: Stream, value: int) -> None:
    if value < 0 or value > 0xFFFFFFFF:
        raise ValueError("u32 out of range")
    write_all(stream, _U32.pack(value))


def read_payload(stream: Stream, *, max_len: int) -> bytes:
    length = read_u32_be(stream)
    if length > max_len:
        raise ValueError(f"frame length {length} exceeds max {max_len}")
    return read_exact(stream, length)


def write_payload(stream: Stream, payload: bytes, *, max_len: int) -> None:
    if len(payload) > max_len:
        raise ValueError("payload exceeds max_len")
    write_u32_be(stream, len(payload))
    write_all(stream, payload)
