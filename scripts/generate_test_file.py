#!/usr/bin/env python3
"""Generate a large test file using streaming writes (no 4 GiB RAM buffer)."""
from __future__ import annotations

import argparse
import os
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", type=Path, default=Path("test_4gb.bin"))
    ap.add_argument(
        "--size-gb",
        type=float,
        default=4.0,
        help="Size in gibibytes (GiB) using 1024**3 bytes per unit.",
    )
    ap.add_argument(
        "--pattern",
        choices=("zeros", "urandom"),
        default="zeros",
        help="zeros is deterministic; urandom is slower but more realistic.",
    )
    args = ap.parse_args()

    total = int(args.size_gb * (1024**3))
    block = 1024 * 1024
    out: Path = args.output
    out.parent.mkdir(parents=True, exist_ok=True)

    written = 0
    with out.open("wb") as f:
        while written < total:
            n = min(block, total - written)
            if args.pattern == "zeros":
                f.write(b"\x00" * n)
            else:
                f.write(os.urandom(n))
            written += n
            if written % (256 * 1024 * 1024) == 0:
                print(f"... {written / (1024**3):.2f} GiB")
    print(f"Wrote {written} bytes to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
