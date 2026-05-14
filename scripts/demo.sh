#!/usr/bin/env bash
# Prerequisites: from repo root, once: python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
#                  && python3 scripts/generate_certs.py && python3 scripts/generate_keys.py

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PY="${PYTHON:-python3}"
if [[ -f ".venv/bin/activate" ]]; then
  # shellcheck disable=SC1091
  source .venv/bin/activate
fi

banner() {
  printf "\n\033[1m======== %s ========\033[0m\n" "$1"
}

banner "1/4  Tiny source file + its SHA-256"
$PY scripts/generate_test_file.py --output ./demo_small.bin --size-gb 0.00001
$PY scripts/verify_hash.py ./demo_small.bin

banner "2/4  Approach A — mTLS (receiver then sender)"
PORT_A=27200
$PY approach-a-tls-mtls/receiver.py --output ./demo_out_a.bin --port "$PORT_A" &
PID_RA=$!
sleep 1
$PY approach-a-tls-mtls/sender.py --file ./demo_small.bin --port "$PORT_A" --server-name localhost
wait "$PID_RA" || true

banner "3/4  Approach B — TCP + AES-GCM + signed manifest"
PORT_B=27201
$PY approach-b-envelope/receiver.py --output ./demo_out_b.bin --port "$PORT_B" &
PID_RB=$!
sleep 1
$PY approach-b-envelope/sender.py --file ./demo_small.bin --port "$PORT_B"
wait "$PID_RB" || true

banner "4/4  SHA-256: source vs out A vs out B (should match)"
$PY scripts/verify_hash.py ./demo_small.bin
$PY scripts/verify_hash.py ./demo_out_a.bin
$PY scripts/verify_hash.py ./demo_out_b.bin

banner "Done (CIAA + threats: DESIGN.md)"
echo "Files: demo_small.bin, demo_out_a.bin, demo_out_b.bin"
