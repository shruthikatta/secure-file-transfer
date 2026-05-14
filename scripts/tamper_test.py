#!/usr/bin/env python3
"""
Demonstration helpers for intentional failures (tamper, wrong cert, kill).

This script edits local artifacts only — it does not perform attacks on remote
hosts without explicit paths provided by the operator.
"""
from __future__ import annotations

import argparse
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[1]


def cmd_tamper_part(part: Path) -> int:
    if not part.is_file():
        print(f"ERROR: missing {part}", file=sys.stderr)
        print(
            "A .part file only exists while a transfer is incomplete. Start receiver, "
            "start sender, then Ctrl+C the sender (or receiver) mid-transfer, then run "
            "this on the path the receiver printed (e.g. ./out_b.bin.part).",
            file=sys.stderr,
        )
        return 2
    data = bytearray(part.read_bytes())
    if not data:
        print("ERROR: empty file; flip impossible", file=sys.stderr)
        return 3
    data[-1] ^= 0xFF
    part.write_bytes(data)
    print(f"Flipped low bit(s) in last byte of {part}")
    return 0


def cmd_wrong_client_cert(repo: Path) -> int:
    """
    Replace client cert+key with the *server's* cert+key pair so PEM loads cleanly,
    but mTLS identity / EKU should still fail closed at the handshake.
    """
    certs = repo / "approach-a-tls-mtls" / "certs"
    bak_crt = certs / "_client.crt.bak"
    bak_key = certs / "_client.key.bak"
    if bak_crt.exists() or bak_key.exists():
        print(
            "ERROR: backup already exists. Run first:\n"
            f"  python3 scripts/tamper_test.py restore-client-cert",
            file=sys.stderr,
        )
        return 3
    for need in ("client.crt", "client.key", "server.crt", "server.key"):
        if not (certs / need).is_file():
            print(f"ERROR: missing {certs / need}", file=sys.stderr)
            return 2
    shutil.copy2(certs / "client.crt", bak_crt)
    shutil.copy2(certs / "client.key", bak_key)
    shutil.copy2(certs / "server.crt", certs / "client.crt")
    shutil.copy2(certs / "server.key", certs / "client.key")
    print(
        "Replaced client.crt + client.key with server.crt + server.key (matched pair).\n"
        "Sender should load; server should reject wrong client identity / EKU (fail closed).\n"
        "Restore originals with:\n"
        f"  python3 scripts/tamper_test.py restore-client-cert\n"
        f"Or regenerate everything:\n"
        f"  python3 scripts/generate_certs.py"
    )
    return 0


def cmd_restore_client_cert(repo: Path) -> int:
    certs = repo / "approach-a-tls-mtls" / "certs"
    bak_crt = certs / "_client.crt.bak"
    bak_key = certs / "_client.key.bak"
    if not bak_crt.is_file() or not bak_key.is_file():
        print("ERROR: no backup found; run generate_certs.py to reset.", file=sys.stderr)
        return 2
    shutil.copy2(bak_crt, certs / "client.crt")
    shutil.copy2(bak_key, certs / "client.key")
    bak_crt.unlink()
    bak_key.unlink()
    print("Restored client.crt and client.key from backup.")
    return 0


def cmd_kill_port(port: int) -> int:
    """Best-effort: connect and RST by immediate close (may not kill server)."""
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=1.0)
        s.close()
        print(
            f"Opened and closed a TCP connection to 127.0.0.1:{port}. "
            "For a mid-transfer kill, press Ctrl+C on sender/receiver during demo."
        )
        return 0
    except OSError as e:
        print(f"(no listener?) {e}")
        return 0


def cmd_spawn_short_transfer(repo: Path, which: str) -> int:
    """
    Optional helper: start receiver in background and run sender with tiny file.
    Intended for quick CI-like smoke tests, not the full 4 GiB run.
    """
    tmp = Path("/tmp/cmpe272_smoke.bin")
    tmp.write_bytes(b"hello-cmpe272" * 1000)
    if which == "a":
        recv = subprocess.Popen(
            [sys.executable, str(repo / "approach-a-tls-mtls" / "receiver.py"), "--output", "/tmp/out_a.bin"],
            cwd=str(repo),
        )
        time.sleep(0.5)
        send = subprocess.run(
            [
                sys.executable,
                str(repo / "approach-a-tls-mtls" / "sender.py"),
                "--file",
                str(tmp),
            ],
            cwd=str(repo),
        )
        recv.terminate()
        recv.wait(timeout=5)
        return send.returncode
    print("Only 'a' implemented for automated smoke; use README commands for B.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="CMPE272 tamper / misconfig demos")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("tamper-part", help="Flip bits in a .part file to force AEAD/hash failure")
    p1.add_argument("part", type=Path)

    sub.add_parser(
        "wrong-client-cert",
        help="Temporarily replace client.crt+key with server's pair (then restore)",
    )
    sub.add_parser(
        "restore-client-cert",
        help="Restore client.crt+key after wrong-client-cert",
    )

    p3 = sub.add_parser("poke-port", help="Open/close TCP to a local port (manual kill still recommended)")
    p3.add_argument("--port", type=int, default=27200)

    args = ap.parse_args()
    repo = _repo_root()
    if args.cmd == "tamper-part":
        return cmd_tamper_part(args.part)
    if args.cmd == "wrong-client-cert":
        return cmd_wrong_client_cert(repo)
    if args.cmd == "restore-client-cert":
        return cmd_restore_client_cert(repo)
    if args.cmd == "poke-port":
        return cmd_kill_port(args.port)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
