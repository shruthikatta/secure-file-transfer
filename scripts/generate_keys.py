#!/usr/bin/env python3
"""Generate Ed25519 signing keys and X25519 static key for Approach B."""
from __future__ import annotations

import argparse
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


def _write_pem(path: Path, data: bytes) -> None:
    path.write_bytes(data)
    path.chmod(0o600)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--out",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "approach-b-envelope" / "keys",
    )
    args = ap.parse_args()
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)

    sender_ed = ed25519.Ed25519PrivateKey.generate()
    recv_ed = ed25519.Ed25519PrivateKey.generate()
    recv_x = x25519.X25519PrivateKey.generate()

    _write_pem(
        out / "sender_ed25519.key",
        sender_ed.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    _write_pem(
        out / "sender_ed25519.pub",
        sender_ed.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )

    _write_pem(
        out / "receiver_ed25519.key",
        recv_ed.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    _write_pem(
        out / "receiver_ed25519.pub",
        recv_ed.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )

    _write_pem(
        out / "receiver_x25519.key",
        recv_x.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )
    _write_pem(
        out / "receiver_x25519.pub",
        recv_x.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )

    print(f"Wrote keys under {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
