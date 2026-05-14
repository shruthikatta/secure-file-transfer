#!/usr/bin/env python3
"""
Approach A: mutual TLS over TCP with chunked streaming and end-to-end SHA-256
of plaintext. TLS record layer provides AEAD (e.g. AES-GCM / ChaCha20-Poly1305
depending on negotiated cipher); the application still hashes plaintext so
truncation or application-level confusion cannot pass as success.

Security-critical: certificate verification is always enabled; client cert is
required by the server; partial output is never renamed until SHA-256 matches.
"""
from __future__ import annotations

import argparse
import json
import secrets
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

# Chunk size on the wire inside the TLS tunnel (plaintext per chunk).
CHUNK_SIZE = 1024 * 1024  # 1 MiB (within 64 KiB – 4 MiB guidance)
MAX_PAYLOAD = CHUNK_SIZE + 256  # small slack for framing/metadata


def _pack_header(
    *,
    mode: int,
    session_id: bytes,
    file_size: int,
    byte_offset: int,
    name: str,
) -> bytes:
    if len(session_id) != 16:
        raise ValueError("session_id must be 16 bytes")
    name_b = name.encode("utf-8")
    if len(name_b) > 0xFFFF:
        raise ValueError("filename too long")
    head = struct.pack(
        ">4sBBH16sQQI",
        MAGIC,
        VERSION,
        mode,
        0,
        session_id,
        file_size,
        byte_offset,
        len(name_b),
    )
    return head + name_b


def _read_ack(sock: ssl.SSLSocket) -> tuple[bool, int, int]:
    payload = framing.read_payload(sock, max_len=256)
    if len(payload) < struct.calcsize(">4sBBHQ"):
        raise ValueError("short ACK")
    magic, ver, ok, err, recv_bytes = struct.unpack(">4sBBHQ", payload[: struct.calcsize(">4sBBHQ")])
    if magic != MAGIC or ver != VERSION:
        raise ValueError("bad ACK magic/version")
    return bool(ok), int(err), int(recv_bytes)


def _ssl_client_context(
    *,
    ca_file: Path,
    cert_file: Path,
    key_file: Path,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    ctx.load_verify_locations(cafile=str(ca_file))
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    return ctx


def _save_session_state(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Approach A: mTLS file sender")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=27200)
    ap.add_argument("--file", required=True, help="Path to file to send")
    ap.add_argument(
        "--ca",
        default=str(REPO_ROOT / "approach-a-tls-mtls" / "certs" / "ca.crt"),
    )
    ap.add_argument(
        "--cert",
        default=str(REPO_ROOT / "approach-a-tls-mtls" / "certs" / "client.crt"),
    )
    ap.add_argument(
        "--key",
        default=str(REPO_ROOT / "approach-a-tls-mtls" / "certs" / "client.key"),
    )
    ap.add_argument(
        "--server-name",
        default="localhost",
        help="TLS SNI / hostname for certificate validation (must match server cert SAN).",
    )
    ap.add_argument(
        "--resume",
        metavar="STATE.json",
        help="Resume using a session state file written by this program.",
    )
    args = ap.parse_args()

    ca_file = Path(args.ca)
    cert_file = Path(args.cert)
    key_file = Path(args.key)
    src = Path(args.file)
    if not src.is_file():
        print(f"ERROR: source file missing: {src}", file=sys.stderr)
        return 2

    file_size = src.stat().st_size
    ctx = _ssl_client_context(ca_file=ca_file, cert_file=cert_file, key_file=key_file)

    session_id: bytes
    byte_offset: int
    state_path: Path | None = None
    if args.resume:
        state_path = Path(args.resume)
        st = json.loads(state_path.read_text(encoding="utf-8"))
        session_id = bytes.fromhex(st["session_id"])
        byte_offset = int(st["byte_offset"])
        if int(st.get("file_size", -1)) != file_size:
            print("ERROR: resume state file_size does not match current file", file=sys.stderr)
            return 2
        mode = MODE_RESUME
        print(f"Resuming session {session_id.hex()} from offset {byte_offset}")
    else:
        session_id = secrets.token_bytes(16)
        byte_offset = 0
        mode = MODE_START
        state_path = Path(f".sender_session_{session_id.hex()}.json")
        _save_session_state(
            state_path,
            {
                "session_id": session_id.hex(),
                "byte_offset": byte_offset,
                "file_size": file_size,
                "host": args.host,
                "port": args.port,
                "file": str(src.resolve()),
                "server_name": args.server_name,
            },
        )
        print(f"New session {session_id.hex()}; state file: {state_path}")

    raw = socket.create_connection((args.host, args.port), timeout=300)
    sock = ctx.wrap_socket(raw, server_hostname=args.server_name)
    sent = byte_offset
    try:
        header = _pack_header(
            mode=mode,
            session_id=session_id,
            file_size=file_size,
            byte_offset=byte_offset,
            name=src.name,
        )
        framing.write_payload(sock, header, max_len=MAX_PAYLOAD)

        ok, err, recv_bytes = _read_ack(sock)
        if not ok:
            print(f"ERROR: receiver rejected handshake err={err}", file=sys.stderr)
            return 3

        if recv_bytes > byte_offset:
            print("ERROR: receiver ahead of sender state; aborting", file=sys.stderr)
            return 3

        # Align sender offset to receiver-confirmed bytes (single source of truth).
        byte_offset = recv_bytes
        if state_path:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            st["byte_offset"] = byte_offset
            _save_session_state(state_path, st)

        print(
            f"Handshake OK. File size={file_size} bytes, starting send at offset={byte_offset}."
        )
        print(
            "Computing SHA-256 incrementally: on resume, the sender replays the skipped "
            "plaintext prefix locally (not re-sent on the wire) so the EOF digest still "
            "covers the full file."
        )
        hasher = StreamingSha256()
        with src.open("rb") as prime_fh:
            left = byte_offset
            while left:
                nread = min(CHUNK_SIZE, left)
                block = prime_fh.read(nread)
                if len(block) != nread:
                    print("ERROR: short read while priming SHA-256", file=sys.stderr)
                    return 4
                hasher.update(block)
                left -= len(block)

        t0 = time.monotonic()
        last_print = t0
        with src.open("rb") as fh:
            fh.seek(byte_offset)
            while sent < file_size:
                to_read = min(CHUNK_SIZE, file_size - sent)
                chunk = fh.read(to_read)
                if len(chunk) != to_read:
                    print("ERROR: short read from disk", file=sys.stderr)
                    return 4
                hasher.update(chunk)
                framing.write_payload(sock, chunk, max_len=MAX_PAYLOAD)
                sent += len(chunk)
                now = time.monotonic()
                if now - last_print >= 1.0:
                    dt = now - t0
                    mbps = (sent - byte_offset) / (1024 * 1024) / dt if dt > 0 else 0.0
                    pct = (100.0 * sent / file_size) if file_size else 100.0
                    print(f"Progress: {sent}/{file_size} bytes ({pct:.2f}%)  throughput ~{mbps:.2f} MiB/s")
                    last_print = now

        digest = hasher.digest()
        print(f"Sender end-to-end SHA-256: {digest.hex()}")
        framing.write_payload(sock, digest, max_len=64)
        dt = time.monotonic() - t0
        mbps = (sent - byte_offset) / (1024 * 1024) / dt if dt > 0 else 0.0
        print(f"Sent EOF digest. Average throughput ~{mbps:.2f} MiB/s (application bytes).")
        # Receiver sends final status line (non-TLS framing) — small plaintext status inside TLS.
        status = framing.read_payload(sock, max_len=4096).decode("utf-8", errors="replace")
        print(status)
        if state_path and state_path.is_file():
            state_path.unlink()
        return 0 if status.strip().upper().startswith("OK") else 5
    except ssl.SSLError as e:
        print(f"ERROR: TLS failure (fail closed): {e}", file=sys.stderr)
        return 6
    except (ConnectionError, BrokenPipeError, OSError) as e:
        print(f"ERROR: network failure mid-transfer: {e}", file=sys.stderr)
        print(
            "Partial file on receiver must not be treated as complete; rerun receiver with --resume.",
            file=sys.stderr,
        )
        if state_path:
            st = json.loads(state_path.read_text(encoding="utf-8"))
            st["byte_offset"] = sent
            _save_session_state(state_path, st)
        return 7
    finally:
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
