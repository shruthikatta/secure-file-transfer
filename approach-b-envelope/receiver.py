#!/usr/bin/env python3
"""
Approach B receiver: mutual Ed25519 authentication, manifest signature verification,
X25519 static-ephemeral ECDH, HKDF-SHA256, AES-256-GCM decryption with AAD.

Fail closed: wrong keys, bad AEAD tag, or SHA-256 mismatch quarantines temp output.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import socket
import struct
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

from common import framing  # noqa: E402
from common.hash_utils import StreamingSha256  # noqa: E402

MAX_FRAME = 1024 * 1024 + 64


def _paths(out: Path) -> tuple[Path, Path]:
    return out.with_suffix(out.suffix + ".part"), out.with_suffix(out.suffix + ".state.json")


def _load_ed25519_private(path: Path) -> ed25519.Ed25519PrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def _load_ed25519_public(path: Path) -> ed25519.Ed25519PublicKey:
    return serialization.load_pem_public_key(path.read_bytes())


def _load_x25519_private(path: Path) -> x25519.X25519PrivateKey:
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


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
    return seed4 + struct.pack(">Q", chunk_index)


def _cleanup(tmp: Path, state: Path) -> None:
    for p in (tmp, state):
        try:
            if p.is_file():
                p.unlink()
        except OSError:
            pass


def _mutual_ed25519_server(
    sock: socket.socket,
    *,
    recv_sign: ed25519.Ed25519PrivateKey,
    sender_sign_pub: ed25519.Ed25519PublicKey,
) -> None:
    ch_r = secrets.token_bytes(32)
    hello_r = {
        "challenge": ch_r.hex(),
        "recv_ed25519_pub": base64.b64encode(
            recv_sign.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        ).decode("ascii"),
    }
    framing.write_payload(sock, json.dumps(hello_r).encode("utf-8"), max_len=4096)

    blob = framing.read_payload(sock, max_len=4096)
    hello_s = json.loads(blob.decode("utf-8"))
    ch_s = bytes.fromhex(hello_s["challenge"])
    sig_r = base64.b64decode(hello_s["sig_recv_challenge"])
    sender_pub_raw = base64.b64decode(hello_s["sender_ed25519_pub"])
    sender_claimed = ed25519.Ed25519PublicKey.from_public_bytes(sender_pub_raw)
    if sender_claimed.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ) != sender_sign_pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ):
        raise ValueError("sender Ed25519 identity mismatch (fail closed)")
    sender_sign_pub.verify(sig_r, ch_r)

    sig_s = recv_sign.sign(ch_s)
    framing.write_payload(
        sock,
        json.dumps({"sig_sender_challenge": base64.b64encode(sig_s).decode("ascii")}).encode(
            "utf-8"
        ),
        max_len=4096,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Approach B: envelope receiver")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=27201)
    ap.add_argument("--output", required=True)
    ap.add_argument(
        "--keys",
        default=str(REPO_ROOT / "approach-b-envelope" / "keys"),
    )
    args = ap.parse_args()

    keys = Path(args.keys)
    recv_sign = _load_ed25519_private(keys / "receiver_ed25519.key")
    recv_x = _load_x25519_private(keys / "receiver_x25519.key")
    sender_sign_pub = _load_ed25519_public(keys / "sender_ed25519.pub")

    out = Path(args.output)
    tmp_path, state_path = _paths(out)

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.bind, args.port))
    listener.listen(1)
    print(f"Listening on {args.bind}:{args.port} (envelope / plain TCP). Output -> {out}")
    print("(Blocking until the sender connects — run sender.py in another terminal.)")

    conn, addr = listener.accept()
    try:
        _mutual_ed25519_server(conn, recv_sign=recv_sign, sender_sign_pub=sender_sign_pub)

        manifest_canonical = framing.read_payload(conn, max_len=1_000_000)
        sig = framing.read_payload(conn, max_len=256)
        try:
            sender_sign_pub.verify(sig, manifest_canonical)
        except InvalidSignature as e:
            print(f"ERROR: manifest signature invalid: {e}", file=sys.stderr)
            return 2

        manifest = json.loads(manifest_canonical.decode("utf-8"))
        if manifest.get("aead") != "AES-256-GCM":
            raise ValueError("unsupported AEAD in manifest")
        file_size = int(manifest["size"])
        chunk_size = int(manifest["chunk_size"])
        expected_hex = manifest["plaintext_sha256"]
        nonce_seed = bytes.fromhex(manifest["nonce_seed_hex"])
        if len(nonce_seed) != 4:
            raise ValueError("bad nonce seed length")
        sender_x_pub_raw = base64.b64decode(manifest["sender_x25519_pub_b64"])
        sender_x_pub = x25519.X25519PublicKey.from_public_bytes(sender_x_pub_raw)
        shared = recv_x.exchange(sender_x_pub)
        key = _derive_file_key(shared, manifest_canonical)
        aes = AESGCM(key)

        manifest_digest = hashlib.sha256(manifest_canonical).hexdigest()
        resume_bytes = 0
        if state_path.is_file() and tmp_path.is_file():
            st = json.loads(state_path.read_text(encoding="utf-8"))
            if st.get("manifest_sha256") == manifest_digest:
                resume_bytes = int(st["bytes_received"])
                if resume_bytes > file_size:
                    raise ValueError("corrupt state bytes_received")
                if resume_bytes != tmp_path.stat().st_size:
                    raise ValueError("state/part size mismatch")
            else:
                raise ValueError(
                    "existing partial state does not match this manifest; delete *.part/*.state.json"
                )
        else:
            if tmp_path.exists() or state_path.exists():
                _cleanup(tmp_path, state_path)
            tmp_path.write_bytes(b"")
            state_path.write_text(
                json.dumps(
                    {
                        "manifest_sha256": manifest_digest,
                        "bytes_received": 0,
                        "expected_size": file_size,
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

        if resume_bytes % chunk_size != 0 and resume_bytes != file_size:
            raise ValueError("resume offset must align to chunk boundaries for this protocol")

        ack = {"bytes_on_disk": resume_bytes}
        framing.write_payload(conn, json.dumps(ack).encode("utf-8"), max_len=4096)

        hasher = StreamingSha256()
        if resume_bytes:
            with tmp_path.open("rb") as rf:
                left = resume_bytes
                while left:
                    block = rf.read(min(chunk_size, left))
                    if not block:
                        raise RuntimeError("unexpected EOF hashing resumed plaintext")
                    hasher.update(block)
                    left -= len(block)

        recv_bytes = resume_bytes
        expect_idx = (resume_bytes // chunk_size) if chunk_size else 0
        t0 = time.monotonic()
        last_print = t0
        with tmp_path.open("ab") as wf:
            while recv_bytes < file_size:
                body = framing.read_payload(conn, max_len=MAX_FRAME)
                if len(body) < 8 + 12 + 16:
                    raise ValueError("chunk too small")
                idx = struct.unpack(">Q", body[:8])[0]
                if idx != expect_idx:
                    raise ValueError("chunk index out of sequence (reordering / tamper)")
                expect_idx += 1
                nonce = body[8:20]
                ct = body[20:]
                if nonce != _nonce(idx, nonce_seed):
                    raise ValueError("nonce mismatch / chunk reordering rejected")
                aad = struct.pack(">Q", idx) + manifest_canonical[:32]
                try:
                    ptxt = aes.decrypt(nonce, ct, aad)
                except Exception as e:
                    raise ValueError(f"AEAD decrypt failed (integrity): {e}") from e
                if recv_bytes + len(ptxt) > file_size:
                    raise ValueError("plaintext overflow vs manifest size")
                wf.write(ptxt)
                wf.flush()
                try:
                    os.fsync(wf.fileno())
                except OSError:
                    pass
                hasher.update(ptxt)
                recv_bytes += len(ptxt)
                st = {
                    "manifest_sha256": manifest_digest,
                    "bytes_received": recv_bytes,
                    "expected_size": file_size,
                }
                state_path.write_text(json.dumps(st, indent=2), encoding="utf-8")
                now = time.monotonic()
                if now - last_print >= 1.0:
                    dt = now - t0
                    mbps = recv_bytes / (1024 * 1024) / dt if dt > 0 else 0.0
                    pct = 100.0 * recv_bytes / file_size if file_size else 100.0
                    print(
                        f"Progress: {recv_bytes}/{file_size} bytes ({pct:.2f}%) ~{mbps:.2f} MiB/s (plaintext)"
                    )
                    last_print = now

        tail = framing.read_payload(conn, max_len=64)
        if tail != b"EOF":
            raise ValueError("missing EOF marker")

        if hasher.hexdigest() != expected_hex:
            print("ERROR: plaintext SHA-256 mismatch after decrypt", file=sys.stderr)
            _cleanup(tmp_path, state_path)
            framing.write_payload(conn, b"FAIL: sha256 mismatch", max_len=256)
            return 3

        os.replace(tmp_path, out)
        try:
            state_path.unlink()
        except OSError:
            pass

        dt = time.monotonic() - t0
        mbps = file_size / (1024 * 1024) / dt if dt > 0 else 0.0
        msg = f"OK: wrote {out} sha256={expected_hex} avg_throughput~{mbps:.2f} MiB/s from={addr}"
        print(msg)
        framing.write_payload(conn, msg.encode("utf-8"), max_len=4096)
        return 0
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        print(
            "Partial ciphertext/plaintext artifacts may remain in *.part / *.state.json; "
            "they are not a valid completed file.",
            file=sys.stderr,
        )
        return 4
    finally:
        try:
            conn.close()
        except OSError:
            pass
        listener.close()


if __name__ == "__main__":
    raise SystemExit(main())
