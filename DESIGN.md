# Design: Secure 4 GB Transfer (Two Approaches)

This document maps **mechanisms → CIAA properties** and records **exact crypto parameters**.

## Architectural intent (why two designs differ)

| Dimension | Approach A (mTLS streaming) | Approach B (signed manifest + envelopes) |
|-----------|----------------------------|-------------------------------------------|
| **Trust anchor** | X.509 chain to local demo CA + **required client cert** | Long-lived **Ed25519** trust + **X25519** static recipient key |
| **Where confidentiality lives** | Primarily **TLS record AEAD** (AES-GCM / ChaCha20-Poly1305 per negotiated suite) | **AES-256-GCM** at application layer on each chunk |
| **Integrity layering** | TLS AEAD per record + **SHA-256 over full plaintext** at application boundary | **GCM tag per chunk** + **AAD binds chunk index + manifest prefix** + **SHA-256 over plaintext** in signed manifest |
| **Availability** | Chunked send + **byte offsets** + `.part/.state.json` + `MODE_RESUME` | Chunked send + **matching manifest digest** in receiver state + sender `.b_sender_*.json` preserving ephemeral X25519 secret |

Approach A demonstrates **standards-based transport security** with interactive ECDHE inside TLS (forward secrecy for the transport keys, modulo long-lived cert keys — see README course discussion).  
Approach B demonstrates **untrusted-wire simulation** where ciphertext is still confidential even if a hypothetical intermediary only sees TCP bytes, because **bulk encryption is explicit AES-GCM** with a **signed manifest** binding metadata and hash.

---

## High-level diagrams

### Approach A

```mermaid
flowchart LR
  S[Sender] -->|mTLS client cert| TLS[TCP + TLS 1.2+]
  TLS -->|mTLS server cert| R[Receiver]
  S -->|length-framed plaintext chunks inside TLS| TLS
  TLS -->|EOF SHA-256| R
  R -->|atomic rename after hash OK| FS[(Final file)]
```

### Approach B

```mermaid
flowchart LR
  S[Sender] -->|Ed25519 mutual challenges| C[Plain TCP control plane]
  C --> R[Receiver]
  S -->|signed manifest + AES-GCM chunks| C
  R -->|decrypt + rolling SHA-256| TMP[(.part temp)]
  TMP -->|hash matches manifest| FS[(Final file)]
```

ASCII (chunk envelope):

```
 u32 len
 [ u64 chunk_index_be | 12-byte nonce | ciphertext... ]
```

---

## Algorithms & parameters

| Item | Approach A | Approach B |
|------|------------|------------|
| Transport | TCP | TCP |
| Handshake / KE | **TLS 1.2+** with Python `ssl`, mutual cert auth | **X25519** ECDH (ephemeral sender, static receiver) |
| Data keys | TLS negotiated symmetric key (ECDHE-based) | **HKDF-SHA256** (`info = secure-4gb-envelope-aes256gcm-v1`, salt = SHA-256(manifest bytes)) |
| Data AEAD | TLS record AEAD (AES-GCM or ChaCha20-Poly1305) | **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`) |
| Nonce strategy | Managed by TLS stack for transport | **12-byte nonce** = 4-byte per-transfer seed (in signed manifest) || **8-byte big-endian chunk index** (unique per chunk; **no (key, nonce) reuse**) |
| AAD | TLS handles record AAD internally | `struct.pack(">Q", chunk_index) \|\| manifest_canonical[:32]` binds ciphertext to index + manifest |
| End-to-end file integrity | **SHA-256** over plaintext (computed streaming on both ends) | Same SHA-256 hex committed in **signed manifest** |
| Authenticity | **X.509 mTLS** (CA-signed server + client certs, `CERT_REQUIRED`, hostname check on client) | **Ed25519** mutual challenge signatures + **Ed25519** manifest signature |
| Chunk size | **1 MiB** plaintext per frame inside TLS | **1 MiB** plaintext per AEAD encryption |
| Partial file handling | Write `*.part`, update `*.state.json`, **rename only after SHA-256 == sender digest** | Same pattern + receiver stores `manifest_sha256` to safely resume |

---

## Key management (demo scope)

* **Approach A:** `scripts/generate_certs.py` mints a local **EC P-256** CA + `server.crt` (`CN=localhost`, SAN `DNS:localhost`, `IP:127.0.0.1`) + `client.crt`. Private keys live only on disk under `approach-a-tls-mtls/certs/`.
* **Approach B:** `scripts/generate_keys.py` writes:
  * `sender_ed25519.{key,pub}` — manifest + challenge signatures
  * `receiver_ed25519.{key,pub}` — challenge signatures
  * `receiver_x25519.{key,pub}` — static ECDH recipient key

**No secrets are embedded in source.** Paths default to the repo tree but can be overridden with flags.

---

## Framing (`common/framing.py`)

All frames: **`u32be length` + payload**, with explicit `max_len` caps to avoid allocation attacks.  
`read_exact` / `write_all` support both **`ssl.SSLSocket`/`socket.socket`** (`recv`/`sendall`) and file-like objects (`read`/`write`).

---

## Threat model (row-by-row)

| Threat | CIAA | Approach A mitigations | Approach B mitigations |
|--------|------|-------------------------|------------------------|
| Passive eavesdropper records the stream | **C** | TLS ciphertext + PFS-style ECDHE (TLS) | AES-GCM ciphertext; ECDH keeps file key off wire |
| Active MITM tampers bytes | **I** | TLS AEAD rejects records; app-level SHA-256 rejects truncated/modified plaintext | GCM decryption fails; AAD binds chunk index; final SHA-256 cross-check |
| Attacker spoofs sender/receiver | **A** | mTLS + CA verification + **hostname check** + required client cert | Ed25519 mutual challenges + manifest signature pinned to known sender public key |
| Replay of an earlier transfer | **I / A** | Fresh TLS session + unique `session_id` in header + new temp output | Fresh mutual challenges each connection; manifest includes `ts` + ephemeral X25519 public key; resumption requires matching signed manifest hash in receiver state |
| Connection drops at 80% | **A** | `.part` + `.state.json` + `MODE_RESUME`; no final rename until SHA-256 OK | Same + sender state retains ephemeral X25519 private key + exact manifest bytes |
| Untrusted intermediary / broker | **C / I** | TLS protects on-path bytes; broker not used | Manifest + AEAD ciphertext only; broker never receives long-lived private keys |

---

## Stretch notes (assignment “nice to have”)

* **Resumability:** both approaches implement resumable offsets with explicit safety checks.
* **Throughput:** both print rolling and average MiB/s (plaintext bytes).
* **Forward secrecy:** Approach A inherits TLS ECDHE properties for the transport keys; Approach B uses a per-transfer ephemeral X25519 key pair (deleted on successful completion when sender state file is removed).
