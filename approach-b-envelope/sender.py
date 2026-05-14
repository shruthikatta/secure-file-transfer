#!/usr/bin/env python3
"""
Approach B sender: mutual Ed25519 authentication, signed manifest, X25519 ECDH,
HKDF-SHA256, AES-256-GCM per chunk with unique nonces and AAD binding chunk
index + manifest prefix. Plain TCP carries only ciphertext envelopes after the
bootstrap handshake.

Resume: sender state file preserves the ephemeral X25519 private key and exact
signed manifest bytes so the symmetric key remains stable across reconnects.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import secrets
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

from common import framing  # noqa: E402
from common.hash_utils import sha256_hex_file  # noqa: E402

CHUNK_SIZE = 1024 * 1024
MAX_FRAME = CHUNK_SIZE + 64


def _load_ed25519_private(path: Path) -> ed25519.Ed25519PrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def _load_ed25519_public(path: Path) -> ed25519.Ed25519PublicKey:
    return serialization.load_pem_public_key(path.read_bytes())


def _load_x25519_public(path: Path) -> x25519.X25519PublicKey:
    return serialization.load_pem_public_key(path.read_bytes())


def _derive_file_key(shared_secret: bytes, manifest_bytes: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(manifest_bytes)
    salt = digest.finalize()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"secure-4gb-envelope-aes256gcm-v1",
    )
    return hkdf.derive(shared_secret)


def _nonce(chunk_index: int, seed4: bytes) -> bytes:
    return seed4 + struct.pack(">Q", chunk_index)[:8]


def _mutual_ed25519(
    sock: socket.socket,
    *,
    sender_sign: ed25519.Ed25519PrivateKey,
    recv_sign_pub: ed25519.Ed25519PublicKey,
) -> None:
    blob = framing.read_payload(sock, max_len=4096)
    hello_r = json.loads(blob.decode("utf-8"))
    ch_r = bytes.fromhex(hello_r["challenge"])
    recv_pub_raw = base64.b64decode(hello_r["recv_ed25519_pub"])
    recv_claimed = ed25519.Ed25519PublicKey.from_public_bytes(recv_pub_raw)
    if recv_claimed.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ) != recv_sign_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ):
        raise ValueError("receiver Ed25519 identity mismatch (fail closed)")

    ch_s = secrets.token_bytes(32)
    sig_r = sender_sign.sign(ch_r)
    hello_s = {
        "challenge": ch_s.hex(),
        "sig_recv_challenge": base64.b64encode(sig_r).decode("ascii"),
        "sender_ed25519_pub": base64.b64encode(
            sender_sign.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii"),
    }
    framing.write_payload(sock, json.dumps(hello_s).encode("utf-8"), max_len=4096)

    blob2 = framing.read_payload(sock, max_len=4096)
    resp = json.loads(blob2.decode("utf-8"))
    sig_s = base64.b64decode(resp["sig_sender_challenge"])
    recv_sign_pub.verify(sig_s, ch_s)


def _save_json(path: Path, obj: dict) -> None:
    path.write_text(json.dumps(obj, indent=2), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Approach B: envelope sender")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=27201)
    ap.add_argument("--file", required=True)
    ap.add_argument(
        "--keys",
        default=str(REPO_ROOT / "approach-b-envelope" / "keys"),
    )
    ap.add_argument("--resume", metavar="STATE.json", help="Resume using saved envelope state.")
    args = ap.parse_args()

    keys = Path(args.keys)
    sender_sign = _load_ed25519_private(keys / "sender_ed25519.key")
    recv_sign_pub = _load_ed25519_public(keys / "receiver_ed25519.pub")
    recv_x_pub = _load_x25519_public(keys / "receiver_x25519.pub")

    src = Path(args.file)
    if not src.is_file():
        print(f"ERROR: missing file {src}", file=sys.stderr)
        return 2

    file_size = src.stat().st_size
    chunk_size = CHUNK_SIZE
    chunk_count = int(math.ceil(file_size / chunk_size)) if file_size else 0

    state_path: Path | None = None
    if args.resume:
        state_path = Path(args.resume)
        st = json.loads(state_path.read_text(encoding="utf-8"))
        manifest_canonical = st["manifest_canonical"]
        sig = bytes.fromhex(st["manifest_sig_hex"])
        eph_priv = serialization.load_pem_private_key(
            st["eph_priv_pem"].encode("utf-8"), password=None
        )
        if not isinstance(eph_priv, x25519.X25519PrivateKey):
            print("ERROR: state file contains non-X25519 key material", file=sys.stderr)
            return 3
        if int(st["file_size"]) != file_size or Path(st["file_path"]) != src.resolve():
            print("ERROR: resume state does not match current file", file=sys.stderr)
            return 3
        resume_bytes = int(st["bytes_completed"])
        print(f"Resuming envelope transfer at byte offset {resume_bytes}")
    else:
        print("Computing source SHA-256 (streaming)...")
        ptxt_sha = sha256_hex_file(src)
        print(f"Source SHA-256: {ptxt_sha}")
        nonce_seed = secrets.token_bytes(4)
        manifest: dict[str, Any] = {
            "v": 1,
            "name": src.name,
            "size": file_size,
            "chunk_size": chunk_size,
            "chunk_count": chunk_count,
            "plaintext_sha256": ptxt_sha,
            "aead": "AES-256-GCM",
            "ts": int(time.time()),
            "nonce_seed_hex": nonce_seed.hex(),
        }
        eph_priv = x25519.X25519PrivateKey.generate()
        eph_pub_bytes = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        manifest["sender_x25519_pub_b64"] = base64.b64encode(eph_pub_bytes).decode("ascii")
        manifest_canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        sig = sender_sign.sign(manifest_canonical)
        state_path = Path(f".b_sender_{secrets.token_hex(8)}.json")
        _save_json(
            state_path,
            {
                "manifest_canonical": manifest_canonical.decode("utf-8"),
                "manifest_sig_hex": sig.hex(),
                "eph_priv_pem": eph_priv.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                ).decode("utf-8"),
                "file_path": str(src.resolve()),
                "file_size": file_size,
                "bytes_completed": 0,
            },
        )
        print(f"Saved sender envelope state: {state_path}")
        resume_bytes = 0

    manifest_canonical_b = (
        manifest_canonical.encode("utf-8")
        if isinstance(manifest_canonical, str)
        else manifest_canonical
    )

    shared = eph_priv.exchange(recv_x_pub)
    key = _derive_file_key(shared, manifest_canonical_b)
    aes = AESGCM(key)
    manifest_obj = json.loads(manifest_canonical_b.decode("utf-8"))
    nonce_seed = bytes.fromhex(manifest_obj["nonce_seed_hex"])

    sock = socket.create_connection((args.host, args.port), timeout=600)
    try:
        _mutual_ed25519(sock, sender_sign=sender_sign, recv_sign_pub=recv_sign_pub)

        framing.write_payload(sock, manifest_canonical_b, max_len=1_000_000)
        framing.write_payload(sock, sig, max_len=256)

        ack_raw = framing.read_payload(sock, max_len=4096)
        ack = json.loads(ack_raw.decode("utf-8"))
        disk_bytes = int(ack.get("bytes_on_disk", 0))
        if disk_bytes != resume_bytes:
            raise ValueError(
                f"receiver reported {disk_bytes} bytes but sender resume is {resume_bytes}"
            )

        start_index = resume_bytes // chunk_size if chunk_size else 0
        sent = resume_bytes
        t0 = time.monotonic()
        last_print = t0
        with src.open("rb") as fh:
            fh.seek(resume_bytes)
            for idx in range(start_index, int(manifest_obj["chunk_count"])):
                remain = file_size - fh.tell()
                to_read = min(chunk_size, remain)
                chunk = fh.read(to_read)
                if len(chunk) != to_read:
                    raise RuntimeError("short disk read")
                nonce = _nonce(idx, nonce_seed)
                aad = struct.pack(">Q", idx) + manifest_canonical_b[:32]
                ct = aes.encrypt(nonce, chunk, aad)
                body = struct.pack(">Q", idx) + nonce + ct
                framing.write_payload(sock, body, max_len=MAX_FRAME)
                sent += len(chunk)
                if state_path:
                    st = json.loads(state_path.read_text(encoding="utf-8"))
                    st["bytes_completed"] = sent
                    _save_json(state_path, st)
                now = time.monotonic()
                if now - last_print >= 1.0:
                    dt = now - t0
                    mbps = (sent - resume_bytes) / (1024 * 1024) / dt if dt > 0 else 0.0
                    pct = 100.0 * sent / file_size if file_size else 100.0
                    print(
                        f"Progress: {sent}/{file_size} bytes ({pct:.2f}%) ~{mbps:.2f} MiB/s (plaintext)"
                    )
                    last_print = now

        framing.write_payload(sock, b"EOF", max_len=64)
        status = framing.read_payload(sock, max_len=4096).decode("utf-8", errors="replace")
        print(status)
        ok = status.strip().upper().startswith("OK")
        if ok and state_path and state_path.is_file():
            state_path.unlink()
        return 0 if ok else 5
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 6
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
