# Approach B — signed manifest + AES-GCM envelopes (plain TCP)

## What this proves

* **Confidentiality:** file bytes on the wire are **AES-256-GCM** ciphertext after bootstrap.
* **Integrity:** per-chunk GCM tag + **AAD** binds `(chunk_index || manifest_prefix)`; final **SHA-256** matches manifest.
* **Authenticity:** **Ed25519** mutual challenge signatures + **Ed25519** manifest signature verified with a pinned public key file.
* **Availability:** `.part` / `.state.json` + sender `.b_sender_*.json` preserving the **ephemeral X25519** secret and exact manifest bytes for safe resume.

## Files

* `sender.py` — mutual auth + manifest + chunked AEAD.
* `receiver.py` — mutual auth + manifest verify + decrypt + atomic rename.
* `keys/` — generated PEM material.

## Regenerate keys

```bash
python3 scripts/generate_keys.py --out approach-b-envelope/keys
```

## Operational note (security)

The sender state file contains an **ephemeral private key** for the transfer. Treat it like a secret until the transfer completes successfully (it is deleted on success).
