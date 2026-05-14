#!/usr/bin/env python3
"""
Approach A receiver: mutual TLS server, chunked receive, streaming SHA-256 over
plaintext, atomic rename only after digest matches sender-reported SHA-256.

Fail closed: TLS verification errors abort; digest mismatch deletes temp/state.
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import ssl
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from common import framing  # noqa: E402
from common.hash_utils import StreamingSha256  # noqa: E402

MAGIC = b"STL1"
VERSION = 1
MODE_START = 0
MODE_RESUME = 1

CHUNK_SIZE = 1024 * 1024
MAX_PAYLOAD = CHUNK_SIZE + 256


def _unpack_header(payload: bytes) -> tuple[int, bytes, int, int, str]:
    base_len = struct.calcsize(">4sBBH16sQQI")
    if len(payload) < base_len:
        raise ValueError("short header")
    magic, ver, mode, _res, session_id, file_size, byte_off, nlen = struct.unpack(
        ">4sBBH16sQQI", payload[:base_len]
    )
    if magic != MAGIC or ver != VERSION:
        raise ValueError("bad header magic/version")
    if mode not in (MODE_START, MODE_RESUME):
        raise ValueError("bad mode")
    if len(payload) != base_len + nlen:
        raise ValueError("header length mismatch")
    name = payload[base_len:].decode("utf-8")
    return int(mode), session_id, int(file_size), int(byte_off), name


def _pack_ack(*, ok: bool, err: int, receiver_bytes: int) -> bytes:
    return struct.pack(">4sBBHQ", MAGIC, VERSION, 1 if ok else 0, err, receiver_bytes)


def _ssl_server_context(
    *,
    ca_file: Path,
    cert_file: Path,
    key_file: Path,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return ctx


def _state_paths(out: Path) -> tuple[Path, Path]:
    return out.with_suffix(out.suffix + ".part"), out.with_suffix(out.suffix + ".state.json")


def _cleanup_failed(tmp: Path, state: Path) -> None:
    for p in (tmp, state):
        try:
            if p.is_file():
                p.unlink()
        except OSError:
            pass


def main() -> int:
    ap = argparse.ArgumentParser(description="Approach A: mTLS file receiver")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=27200)
    ap.add_argument(
        "--output",
        required=True,
        help="Final output path (written to .part then renamed on success).",
    )
    ap.add_argument(
        "--ca",
        default=str(REPO_ROOT / "approach-a-tls-mtls" / "certs" / "ca.crt"),
    )
    ap.add_argument(
        "--cert",
        default=str(REPO_ROOT / "approach-a-tls-mtls" / "certs" / "server.crt"),
    )
    ap.add_argument(
        "--key",
        default=str(REPO_ROOT / "approach-a-tls-mtls" / "certs" / "server.key"),
    )
    args = ap.parse_args()

    out = Path(args.output)
    tmp_path, state_path = _state_paths(out)
    ca_file = Path(args.ca)
    cert_file = Path(args.cert)
    key_file = Path(args.key)

    ctx = _ssl_server_context(ca_file=ca_file, cert_file=cert_file, key_file=key_file)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.bind, args.port))
    listener.listen(1)
    print(f"Listening on {args.bind}:{args.port} (mTLS). Output -> {out}")
    print("(Blocking until the sender connects — run sender.py in another terminal.)")

    ssl_sock: ssl.SSLSocket | None = None
    conn, addr = listener.accept()
    try:
        ssl_sock = ctx.wrap_socket(conn, server_side=True)
    except ssl.SSLError as e:
        print(f"ERROR: TLS handshake failed (fail closed): {e}", file=sys.stderr)
        conn.close()
        listener.close()
        return 2

    assert ssl_sock is not None
    try:
        peer = ssl_sock.getpeercert()
        if peer is None:
            print("ERROR: client did not present a certificate", file=sys.stderr)
            framing.write_payload(ssl_sock, _pack_ack(ok=False, err=2, receiver_bytes=0), max_len=256)
            return 3

        header = framing.read_payload(ssl_sock, max_len=MAX_PAYLOAD)
        mode, session_id, file_size, sender_off, name = _unpack_header(header)

        recv_bytes = 0
        state: dict
        if mode == MODE_START:
            if tmp_path.exists() or state_path.exists():
                framing.write_payload(
                    ssl_sock, _pack_ack(ok=False, err=7, receiver_bytes=0), max_len=256
                )
                print(
                    "ERROR: partial transfer artifacts exist; sender must use MODE_RESUME "
                    "or delete *.part / *.state.json next to output",
                    file=sys.stderr,
                )
                return 4
            tmp_path.write_bytes(b"")
            state = {
                "session_id": session_id.hex(),
                "file_size": file_size,
                "filename": name,
                "tmp_path": str(tmp_path),
                "bytes_received": 0,
            }
            state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
            framing.write_payload(ssl_sock, _pack_ack(ok=True, err=0, receiver_bytes=0), max_len=256)
        elif mode == MODE_RESUME:
            if not state_path.is_file() or not tmp_path.is_file():
                framing.write_payload(
                    ssl_sock, _pack_ack(ok=False, err=1, receiver_bytes=0), max_len=256
                )
                print("ERROR: resume requested but state/part missing", file=sys.stderr)
                return 5
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if state["session_id"] != session_id.hex():
                framing.write_payload(
                    ssl_sock, _pack_ack(ok=False, err=3, receiver_bytes=0), max_len=256
                )
                print("ERROR: session id mismatch for resume", file=sys.stderr)
                return 6
            if int(state["file_size"]) != file_size:
                framing.write_payload(
                    ssl_sock, _pack_ack(ok=False, err=4, receiver_bytes=0), max_len=256
                )
                print("ERROR: file_size mismatch for resume", file=sys.stderr)
                return 7
            recv_bytes = int(state["bytes_received"])
            if recv_bytes != tmp_path.stat().st_size:
                framing.write_payload(
                    ssl_sock, _pack_ack(ok=False, err=5, receiver_bytes=0), max_len=256
                )
                print("ERROR: state bytes_received does not match part file size", file=sys.stderr)
                return 8
            if int(sender_off) != recv_bytes:
                framing.write_payload(
                    ssl_sock, _pack_ack(ok=False, err=6, receiver_bytes=recv_bytes), max_len=256
                )
                print(
                    "ERROR: sender/receiver byte offsets disagree; fix sender state or restart clean",
                    file=sys.stderr,
                )
                return 9
            framing.write_payload(
                ssl_sock, _pack_ack(ok=True, err=0, receiver_bytes=recv_bytes), max_len=256
            )
        else:
            framing.write_payload(ssl_sock, _pack_ack(ok=False, err=99, receiver_bytes=0), max_len=256)
            return 10

        hasher = StreamingSha256()
        # If resuming, rebuild hash over existing bytes (streaming, bounded memory).
        if recv_bytes > 0:
            with tmp_path.open("rb") as rf:
                remaining = recv_bytes
                while remaining > 0:
                    block = rf.read(min(CHUNK_SIZE, remaining))
                    if not block:
                        raise RuntimeError("unexpected EOF while hashing resumed prefix")
                    hasher.update(block)
                    remaining -= len(block)

        t0 = time.monotonic()
        last_print = t0
        with tmp_path.open("ab") as out_f:
            while recv_bytes < file_size:
                chunk = framing.read_payload(ssl_sock, max_len=MAX_PAYLOAD)
                if recv_bytes + len(chunk) > file_size:
                    raise ValueError("chunk would exceed declared file_size (tamper?)")
                out_f.write(chunk)
                out_f.flush()
                os.fsync(out_f.fileno())
                hasher.update(chunk)
                recv_bytes += len(chunk)
                state["bytes_received"] = recv_bytes
                state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
                now = time.monotonic()
                if now - last_print >= 1.0:
                    dt = now - t0
                    mbps = recv_bytes / (1024 * 1024) / dt if dt > 0 else 0.0
                    pct = (100.0 * recv_bytes / file_size) if file_size else 100.0
                    print(
                        f"Progress: {recv_bytes}/{file_size} bytes ({pct:.2f}%) ~{mbps:.2f} MiB/s"
                    )
                    last_print = now

        digest = framing.read_payload(ssl_sock, max_len=64)
        if len(digest) != 32:
            raise ValueError("digest must be 32 bytes")

        if hasher.digest() != digest:
            print("ERROR: SHA-256 mismatch — discarding partial output (fail closed).", file=sys.stderr)
            _cleanup_failed(tmp_path, state_path)
            framing.write_payload(
                ssl_sock,
                b"FAIL: sha256 mismatch",
                max_len=256,
            )
            return 10

        os.replace(tmp_path, out)
        try:
            state_path.unlink()
        except OSError:
            pass

        hex_d = digest.hex()
        dt = time.monotonic() - t0
        mbps = file_size / (1024 * 1024) / dt if dt > 0 else 0.0
        msg = (
            f"OK: wrote {out}  sha256={hex_d}  avg_throughput~{mbps:.2f} MiB/s  from={addr}"
        )
        print(msg)
        framing.write_payload(ssl_sock, msg.encode("utf-8"), max_len=4096)
        return 0
    except (ssl.SSLError, ConnectionError, ValueError, OSError) as e:
        print(f"ERROR: {e}", file=sys.stderr)
        print(
            "Transfer incomplete — partial data left in .part + .state.json for resumable retry.",
            file=sys.stderr,
        )
        return 11
    finally:
        if ssl_sock is not None:
            try:
                ssl_sock.close()
            except OSError:
                pass
        listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
