# Approach A — mutual TLS streaming

## What this proves

* **Confidentiality / Integrity (transport):** TLS 1.2+ record **AEAD** (AES-GCM or ChaCha20-Poly1305 depending on negotiation).
* **Integrity (application):** streaming **SHA-256** over plaintext; receiver compares sender’s EOF digest.
* **Authenticity:** **mTLS** with `ssl.CERT_REQUIRED`, CA verification, and **client certificate required**.
* **Availability:** chunked transfer + `.part` / `.state.json` + `MODE_RESUME`.

## Files

* `sender.py` — TLS client, frames chunks + EOF digest.
* `receiver.py` — TLS server, writes `*.part`, updates state, **atomic rename** only on success.
* `certs/` — generated PEMs (**do not commit secrets to a public class repo**).

## Regenerate certs

```bash
python3 scripts/generate_certs.py --out approach-a-tls-mtls/certs
```

## Common pitfalls (avoided here)

* No `CERT_NONE` / no disabled hostname verification.
* No “trust on first use” bypass.
* Partial output is **not** placed at the final filename until SHA-256 matches.
