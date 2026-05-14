# Secure 4 GB File Transfer (CMPE 272)

Two **architecturally distinct** end-to-end secure file transfers over an untrusted network path, implemented in **Python 3.10+** with `ssl` + **TLS 1.2+ / mTLS** (Approach A) and **application-layer AES-256-GCM** with **Ed25519-signed manifests** and **X25519 ECDH** (Approach B). Both satisfy **CIAA** (Confidentiality, Integrity, Authenticity, Availability) using **AEAD only** (`cryptography` AES-GCM; TLS record encryption is also AEAD), **SHA-256 over plaintext**, **streaming chunk I/O**, **temp files + atomic rename**, and **resumable / fail-safe** semantics.

> Do **not** commit generated keys, certs, or multi-gigabyte test blobs. They are gitignored by default.

## Install (fresh clone, under 5 minutes)

```bash
cd secure-4gb-transfer
python3 -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 scripts/generate_certs.py
python3 scripts/generate_keys.py
```

## Generate a test file (small demo vs 4 GiB)

**Small (fast demo):**

```bash
python3 scripts/generate_test_file.py --output ./small.bin --size-gb 0.00001
```

**4 GiB (assignment-scale):**

```bash
python3 scripts/generate_test_file.py --output ./test_4gb.bin --size-gb 4 --pattern zeros
# or (slower):
# python3 scripts/generate_test_file.py --output ./test_4gb.bin --size-gb 4 --pattern urandom
```

## Verify SHA-256 (both ends)

```bash
python3 scripts/verify_hash.py ./small.bin
python3 scripts/verify_hash.py ./received_small.bin
```

## Approach A — mutual TLS streaming (TCP)

**Terminal 1 (receiver listens once, then exits after one transfer):**

```bash
python3 approach-a-tls-mtls/receiver.py --output ./out_a.bin --port 27200
```

**Terminal 2 (sender):**

```bash
python3 approach-a-tls-mtls/sender.py --file ./small.bin --port 27200 --server-name localhost
```

**4 GiB example (same commands, different file):**

```bash
python3 approach-a-tls-mtls/receiver.py --output ./out_4gb_a.bin --port 27200
python3 approach-a-tls-mtls/sender.py --file ./test_4gb.bin --port 27200 --server-name localhost
```

### Approach A — resume after a dropped connection

1. Interrupt the sender mid-transfer (Ctrl+C). The receiver leaves `./out_a.bin.part` + `./out_a.bin.state.json`.
2. Restart the receiver on the **same** `--output` path (it will accept `MODE_RESUME`).
3. Re-run the sender with `--resume` pointing at the `.sender_session_*.json` path printed at the start of the first run, and ensure the same `--file` is used.

```bash
python3 approach-a-tls-mtls/receiver.py --output ./out_a.bin --port 27200
python3 approach-a-tls-mtls/sender.py --file ./test_4gb.bin --port 27200 --server-name localhost \
  --resume ./.sender_session_<SESSIONHEX>.json
```

## Approach B — signed manifest + AES-GCM envelopes (plain TCP)

**Terminal 1:**

```bash
python3 approach-b-envelope/receiver.py --output ./out_b.bin --port 27201
```

**Terminal 2:**

```bash
python3 approach-b-envelope/sender.py --file ./small.bin --port 27201
```

The sender prints a `.b_sender_*.json` state file; keep it for resuming the **same** transfer.

**4 GiB example:**

```bash
python3 approach-b-envelope/receiver.py --output ./out_4gb_b.bin --port 27201
python3 approach-b-envelope/sender.py --file ./test_4gb.bin --port 27201
```

### Approach B — resume

Leave the receiver’s `./out_b.bin.part` + `./out_b.bin.state.json` in place, restart the receiver, then:

```bash
python3 approach-b-envelope/sender.py --file ./test_4gb.bin --port 27201 --resume ./.b_sender_<HEX>.json
```

The receiver ACKs `bytes_on_disk`; the sender must agree or the session aborts (fail closed).

## Failure demonstrations (CIAA grading hooks)

| Scenario | What to run |
|----------|-------------|
| **Tamper ciphertext / partial file** | While paused mid-transfer, run `python3 scripts/tamper_test.py tamper-part ./out_b.bin.part` (Approach B) or the analogous `./out_a.bin.part` for Approach A, then resume — AEAD / SHA-256 must fail loudly. |
| **Wrong cert / identity** | `python3 scripts/tamper_test.py wrong-client-cert` then run Approach A sender — expect TLS / verification **fail closed**. Restore: `python3 scripts/tamper_test.py restore-client-cert` (or `python3 scripts/generate_certs.py` to reset everything). |
| **Wrong keys (Approach B)** | Temporarily swap `approach-b-envelope/keys/sender_ed25519.pub` with a random PEM; mutual auth or manifest verification must fail. |
| **Killed connection** | Ctrl+C sender or receiver mid-transfer — final file must **not** exist under the destination name unless SHA-256 verification succeeded. |

## Layout

```
secure-4gb-transfer/
  README.md
  DESIGN.md
  AI_NOTES.md
  common/
  approach-a-tls-mtls/
  approach-b-envelope/
  scripts/
```

See `DESIGN.md` for algorithms, framing, key material, and the threat-model table.
