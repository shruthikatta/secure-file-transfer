# AI Notes (CMPE 272 — Secure 4 GB Transfer)

This submission was built with **Claude (Cursor agent)** under the course’s AI-assisted requirement. The human author reviewed **every crypto-adjacent line** (TLS verification paths, AEAD nonce construction, HKDF labels/salt, manifest canonicalization, fail-closed error handling, and temp-file rename logic).

## What the AI scaffolded end-to-end

* Repository skeleton matching the instructor’s directory constraints.
* Shared **length-prefix framing** utilities and **streaming SHA-256** helper.
* Approach A **mTLS** sender/receiver with chunked streaming + EOF digest.
* Approach B **Ed25519 + X25519 + HKDF + AES-GCM** envelope format, including resumability strategy.
* Operational scripts (`generate_certs.py`, `generate_keys.py`, `generate_test_file.py`, `verify_hash.py`, `tamper_test.py`) and documentation drafts.

## Where the model was wrong / needed correction

1. **Framing + sockets:** an early draft used `read()` / `write()` directly on raw `socket.socket` objects. That is **invalid** on Python sockets and failed immediately at runtime (`'socket' object has no attribute 'read'`). The fix was to teach `common/framing.py` to use **`recv` / `sendall`** for sockets while preserving file-like support for TLS wrappers if needed.
2. **Resume + symmetric keys (Approach B):** an initial sketch re-derived the AES key using a *fresh* ephemeral X25519 key on reconnect, which would make resumption **cryptographically impossible** (distinct key, undecryptable prior ciphertext). The fix was to persist the **ephemeral X25519 private key** and **exact signed manifest bytes** in a sender-only state file (never committed), so chunk keys remain stable across reconnects.

## One insecure suggestion that was rejected

**“Disable TLS certificate verification for the demo CA / use `ssl.CERT_NONE` to avoid hostname issues.”**  
That was rejected outright: it would destroy **Authenticity** and violate the assignment’s explicit **fail closed** / “never skip verification” requirement. Instead, the project generates a proper **localhost SAN** server certificate and uses `--server-name localhost` with **`CERT_REQUIRED`** on both ends.

## One thing the model did better than expected

It produced a **threat-model-aligned decomposition** quickly (mapping CIAA to concrete checks like “no rename until SHA-256 matches” and “chunk index in AAD”), which accelerated turning the grading rubric into executable acceptance criteria.

## One thing the model did worse than expected

It initially under-specified **cross-session cryptographic state** for Approach B (treating resume as purely a transport concern). In real systems, **resumability is a key-lifecycle problem**, not just a buffer offset — that needed an explicit persisted secret decision.

## Other tools

macOS `textutil` was used to extract text from the provided **`.doc`** brief because the raw binary `.doc` was not directly readable in-editor.
