#!/usr/bin/env python3
"""Print SHA-256 (hex) of a file using streaming reads."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from common.hash_utils import sha256_hex_file  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file", type=Path)
    args = ap.parse_args()
    p: Path = args.file
    if not p.is_file():
        print(f"ERROR: not a file: {p}", file=sys.stderr)
        return 2
    print(sha256_hex_file(p))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
